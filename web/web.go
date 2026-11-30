// Package web is what the browser reaches on Go directly, not through a
// page: the passkey ceremonies @laravel/passkeys runs, and the link in a
// verification email. vite.config.ts lists these paths as backendPaths, so
// the renderer forwards them here.
package web

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rsc-kit/go-starter-kit/app"
	"github.com/rsc-kit/go-starter-kit/auth"
	"github.com/rsc-kit/go-starter-kit/session"
)

// Routes adds the browser routes to mux, under the session manager and
// Go's cross-origin protection.
func Routes(mux *http.ServeMux) error {
	u, _ := url.Parse(app.URL)

	// A challenge is answered within five minutes or not at all: without a
	// limit of its own it was good for as long as the session that held it.
	wait := webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTimeout, TimeoutUVD: ceremonyTimeout}

	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: app.Name,
		RPID:          u.Hostname(),
		RPOrigins:     []string{app.URL},
		Timeouts:      webauthn.TimeoutsConfig{Login: wait, Registration: wait},
	})
	if err != nil {
		return err
	}

	p := &passkeys{wa: wa}
	browser := http.NewServeMux()
	browser.HandleFunc("GET /user/passkeys/options", p.registerOptions)
	browser.HandleFunc("POST /user/passkeys", p.register)
	browser.HandleFunc("GET /passkeys/login/options", p.loginOptions)
	browser.HandleFunc("POST /passkeys/login", p.login)
	browser.HandleFunc("GET /passkeys/confirm/options", p.confirmOptions)
	browser.HandleFunc("POST /passkeys/confirm", p.confirm)
	browser.HandleFunc("GET /auth/verify-email/{token}", verifyEmail)

	// A POST from another site carrying the visitor's cookie is refused.
	handler := http.NewCrossOriginProtection().Handler(session.Manager.LoadAndSave(browser))
	for _, path := range []string{"/user/passkeys", "/user/passkeys/", "/passkeys/", "/auth/"} {
		mux.Handle(path, handler)
	}

	return nil
}

type passkeys struct{ wa *webauthn.WebAuthn }

// The ceremony's challenge waits in the session between the two requests -
// except a sign-in's, which a guest begins: see loginOptions.
const ceremonyKey = "passkey.ceremony"

// ceremonyTimeout is how long a challenge waits for its answer.
const ceremonyTimeout = 5 * time.Minute

// passwordTimeout is how long a confirmed password stands: three hours, as
// the pages' password.confirm guard has it.
const passwordTimeout = 3 * time.Hour

func (p *passkeys) registerOptions(w http.ResponseWriter, r *http.Request) {
	s := session.FromRequest(r)
	u, ok := confirmed(w, r, s)
	if !ok {
		return
	}

	wu, err := app.ForWebAuthn(r.Context(), u)
	if err != nil {
		fail(w, err)
		return
	}

	creation, data, err := p.wa.BeginRegistration(wu,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(wu.WebAuthnCredentials()).CredentialDescriptors()),
	)
	if err != nil {
		fail(w, err)
		return
	}

	options(w, s, data, creation.Response)
}

func (p *passkeys) register(w http.ResponseWriter, r *http.Request) {
	s := session.FromRequest(r)
	u, ok := confirmed(w, r, s)
	if !ok {
		return
	}

	var body struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		refuse(w, http.StatusBadRequest, "The request could not be read.")
		return
	}

	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 255 {
		refuse(w, http.StatusUnprocessableEntity, "Give the passkey a name of at most 255 characters.")
		return
	}

	data, ok := ceremony(w, s)
	if !ok {
		return
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Credential)
	if err != nil {
		refuse(w, http.StatusUnprocessableEntity, "The passkey could not be registered.")
		return
	}

	wu, err := app.ForWebAuthn(r.Context(), u)
	if err != nil {
		fail(w, err)
		return
	}

	credential, err := p.wa.CreateCredential(wu, *data, parsed)
	if err != nil {
		refuse(w, http.StatusUnprocessableEntity, "The passkey could not be registered.")
		return
	}

	if err := app.CreatePasskey(r.Context(), u.ID, body.Name, credential); err != nil {
		fail(w, err)
		return
	}

	answer(w, map[string]any{})
}

// loginOptions begins a sign-in. Its challenge waits in a signed cookie of
// its own, not the session: asking for options is a GET anyone can make, and
// each wrote a session row for a guest who had none.
func (p *passkeys) loginOptions(w http.ResponseWriter, r *http.Request) {
	assertion, data, err := p.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, err)
		return
	}

	raw, err := json.Marshal(data)
	if err != nil {
		fail(w, err)
		return
	}

	payload := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, loginCookie(payload+"."+auth.SignData(loginPurpose+payload, app.Key), int(ceremonyTimeout/time.Second)))
	answer(w, map[string]any{"options": assertion.Response})
}

// The sign-in challenge's cookie, and what its signature is for.
const (
	loginCookieName = "passkey_login"
	loginPurpose    = "passkey-login|"
)

func loginCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     loginCookieName,
		Value:    value,
		Path:     "/passkeys/login",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   app.Secure(),
		SameSite: http.SameSiteStrictMode,
	}
}

// loginCeremony is the challenge loginOptions set, signed by this app, and
// spent: the cookie is cleared as it is read. Its expiry is the challenge's
// own, which ValidatePasskeyLogin enforces.
func loginCeremony(w http.ResponseWriter, r *http.Request) (*webauthn.SessionData, bool) {
	c, err := r.Cookie(loginCookieName)
	http.SetCookie(w, loginCookie("", -1))

	var data webauthn.SessionData
	if err == nil {
		payload, signature, _ := strings.Cut(c.Value, ".")
		raw, decodeErr := base64.RawURLEncoding.DecodeString(payload)
		if decodeErr == nil && auth.VerifySignature(loginPurpose+payload, signature, app.Key) && json.Unmarshal(raw, &data) == nil {
			return &data, true
		}
	}

	refuse(w, http.StatusUnprocessableEntity, "The passkey request expired. Please try again.")

	return nil, false
}

// login signs in whoever holds the passkey. A passkey is both factors, so
// no two-factor code is asked for after it.
func (p *passkeys) login(w http.ResponseWriter, r *http.Request) {
	s := session.FromRequest(r)

	parsed, ok := credential(w, r)
	if !ok {
		return
	}

	data, ok := loginCeremony(w, r)
	if !ok {
		return
	}

	// By the passkey and, where it is known, the address, as Laravel's: ten
	// failed answers a minute with one credential from one place. Only an
	// answer that failed counts - a credential's ID is no secret, and
	// counting every post let anyone who had one hold it at its limit. The
	// address is unknown when the renderer forwards none: every request then
	// comes from loopback, and keying on that put every visitor under one.
	limit := "passkey-login:" + parsed.ID
	if addr, known := clientIP(r); known {
		limit += "|" + addr
	}
	if app.PasskeyLimit.TooMany(limit) {
		refuse(w, http.StatusTooManyRequests, "Too many attempts. Please try again in a minute.")
		return
	}

	var found *app.Passkey
	user, credential, err := p.wa.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		passkey, err := app.FindPasskey(r.Context(), rawID)
		if err != nil || passkey == nil {
			return nil, errors.Join(errors.New("unknown passkey"), err)
		}

		if string(userHandle) != strconv.FormatInt(passkey.UserID, 10) {
			return nil, errors.New("the passkey is someone else's")
		}

		u, err := app.FindUser(r.Context(), passkey.UserID)
		if err != nil || u == nil {
			return nil, errors.Join(errors.New("no such user"), err)
		}

		found = passkey

		return app.ForWebAuthn(r.Context(), u)
	}, *data, parsed)
	if err != nil || cloned(credential) {
		app.PasskeyLimit.Attempt(limit)
		refuse(w, http.StatusUnprocessableEntity, "This passkey could not sign you in.")
		return
	}
	app.PasskeyLimit.Reset(limit)

	if err := found.Used(r.Context(), credential); err != nil {
		fail(w, err)
		return
	}

	u := user.(*app.WebAuthnUser).User
	if err := app.Auth.For(r.Context(), s).Login(u); err != nil {
		fail(w, err)
		return
	}
	app.Stamp(s, u)

	answer(w, map[string]string{"redirect": app.Intended(s, "/dashboard")})
}

func (p *passkeys) confirmOptions(w http.ResponseWriter, r *http.Request) {
	s := session.FromRequest(r)
	u, ok := signedIn(w, r, s)
	if !ok {
		return
	}

	wu, err := app.ForWebAuthn(r.Context(), u)
	if err != nil {
		fail(w, err)
		return
	}

	assertion, data, err := p.wa.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		refuse(w, http.StatusUnprocessableEntity, "You have no passkeys to confirm with.")
		return
	}

	options(w, s, data, assertion.Response)
}

// confirm stands in for the password: it was given just now.
func (p *passkeys) confirm(w http.ResponseWriter, r *http.Request) {
	s := session.FromRequest(r)
	u, ok := signedIn(w, r, s)
	if !ok {
		return
	}

	parsed, ok := credential(w, r)
	if !ok {
		return
	}

	data, ok := ceremony(w, s)
	if !ok {
		return
	}

	wu, err := app.ForWebAuthn(r.Context(), u)
	if err != nil {
		fail(w, err)
		return
	}

	credential, err := p.wa.ValidateLogin(wu, *data, parsed)
	if err != nil || cloned(credential) {
		refuse(w, http.StatusUnprocessableEntity, "This passkey could not confirm it is you.")
		return
	}

	// The counter it moved to is kept before the answer counts: one that
	// could not be written would let the same answer's counter pass again.
	passkey, err := app.FindPasskey(r.Context(), credential.ID)
	if err == nil && passkey == nil {
		err = errors.New("the passkey that confirmed is gone")
	}
	if err == nil {
		err = passkey.Used(r.Context(), credential)
	}
	if err != nil {
		fail(w, err)
		return
	}

	s.Put("auth.password_confirmed_at", time.Now().Unix())
	answer(w, map[string]string{"redirect": app.Intended(s, "/dashboard")})
}

// credential is the passkey's answer the browser posted.
func credential(w http.ResponseWriter, r *http.Request) (*protocol.ParsedCredentialAssertionData, bool) {
	var body struct {
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		refuse(w, http.StatusBadRequest, "The request could not be read.")
		return nil, false
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(body.Credential)
	if err != nil {
		refuse(w, http.StatusUnprocessableEntity, "The passkey's answer could not be read.")
		return nil, false
	}

	return parsed, true
}

// verifyEmail is the link a verification email carries. It needs the
// visitor signed in, as Laravel's does, and sends them to sign in first.
func verifyEmail(w http.ResponseWriter, r *http.Request) {
	s := session.FromRequest(r)
	u, _, err := app.Auth.For(r.Context(), s).User()
	if u != nil && !app.Current(s, u) {
		u = nil
	}
	if err != nil {
		fail(w, err)
		return
	}

	if u == nil {
		s.Put("url.intended", r.URL.RequestURI())
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	ok, err := app.VerifyEmail(r.Context(), u, r.PathValue("token"))
	if err != nil {
		fail(w, err)
		return
	}

	if !ok {
		http.Error(w, "This verification link is invalid or has expired. Ask for another from the verification page.", http.StatusForbidden)
		return
	}

	http.Redirect(w, r, "/dashboard?verified=1", http.StatusSeeOther)
}

func signedIn(w http.ResponseWriter, r *http.Request, s *session.Session) (*app.User, bool) {
	u, ok, err := app.Auth.For(r.Context(), s).User()
	if err != nil {
		fail(w, err)
		return nil, false
	}
	ok = ok && app.Current(s, u)

	if !ok {
		refuse(w, http.StatusUnauthorized, "Unauthenticated.")
		return nil, false
	}

	return u, true
}

// confirmed is signedIn, with the password given in the last three hours. A
// passkey is a way in that outlives the password, and the page that offers
// one asks for this - but the page is not the only thing that can post here.
func confirmed(w http.ResponseWriter, r *http.Request, s *session.Session) (*app.User, bool) {
	u, ok := signedIn(w, r, s)
	if !ok {
		return nil, false
	}

	if at := s.GetInt64("auth.password_confirmed_at"); at <= 0 || time.Since(time.Unix(at, 0)) >= passwordTimeout {
		refuse(w, http.StatusForbidden, "Confirm your password to add a passkey.")
		return nil, false
	}

	return u, true
}

// cloned reports an authenticator whose counter did not move forward: two
// copies of one passkey are answering, and neither is let in on it. The
// counter kept is left where it was, so the copy that is ahead still works.
func cloned(credential *webauthn.Credential) bool {
	return credential != nil && credential.Authenticator.CloneWarning
}

func options(w http.ResponseWriter, s *session.Session, data *webauthn.SessionData, opts any) {
	raw, err := json.Marshal(data)
	if err != nil {
		fail(w, err)
		return
	}

	s.Put(ceremonyKey, string(raw))
	answer(w, map[string]any{"options": opts})
}

func ceremony(w http.ResponseWriter, s *session.Session) (*webauthn.SessionData, bool) {
	raw := s.PopString(ceremonyKey)

	var data webauthn.SessionData
	if raw == "" || json.Unmarshal([]byte(raw), &data) != nil {
		refuse(w, http.StatusUnprocessableEntity, "The passkey request expired. Please try again.")
		return nil, false
	}

	return &data, true
}

// clientIP is the visitor's address, and whether it is known. These routes
// are reached through the renderer, which connects from loopback and passes
// on X-Forwarded-For only when RSC_TRUST_FORWARDED=1 says a proxy of the
// deployment's own wrote it - so the header is believed from a loopback peer
// and from nobody else, who could write whatever address they liked. Its
// first hop is the visitor, as the renderer reads it for a host call. A
// loopback peer with no such header is the renderer, not the visitor: the
// address is not known.
func clientIP(r *http.Request) (string, bool) {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}

	if ip := net.ParseIP(peer); ip != nil && ip.IsLoopback() {
		first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ",")
		if forwarded := net.ParseIP(strings.TrimSpace(first)); forwarded != nil {
			return forwarded.String(), true
		}

		return peer, false
	}

	return peer, true
}

func answer(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func refuse(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
}

func fail(w http.ResponseWriter, err error) {
	log.Printf("web: %v", err)
	refuse(w, http.StatusInternalServerError, "Something went wrong.")
}
