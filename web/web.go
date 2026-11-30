// Package web is what the browser reaches on Go directly, not through a
// page: the passkey ceremonies @laravel/passkeys runs, and the link in a
// verification email. vite.config.ts lists these paths as backendPaths, so
// the renderer forwards them here.
package web

import (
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
	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
	"github.com/rsc-kit/go-starter-kit/session"
)

// Routes adds the browser routes to mux, under the session manager and
// Go's cross-origin protection.
func Routes(mux *http.ServeMux) error {
	u, _ := url.Parse(app.URL)

	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: app.Name,
		RPID:          u.Hostname(),
		RPOrigins:     []string{app.URL},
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

// The ceremony's challenge waits in the session between the two requests.
const ceremonyKey = "passkey.ceremony"

func (p *passkeys) registerOptions(w http.ResponseWriter, r *http.Request) {
	s := session.FromRequest(r)
	u, ok := signedIn(w, r, s)
	if !ok {
		return
	}

	// A passkey is a way in that outlives the password: whoever adds one
	// gave the password in the last three hours, as the page that offers
	// it asks. The page is not the only thing that can post here.
	if at := s.GetInt64("auth.password_confirmed_at"); at <= 0 || time.Since(time.Unix(at, 0)) >= 3*time.Hour {
		refuse(w, http.StatusForbidden, "Confirm your password to add a passkey.")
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
	u, ok := signedIn(w, r, s)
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

func (p *passkeys) loginOptions(w http.ResponseWriter, r *http.Request) {
	assertion, data, err := p.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, err)
		return
	}

	options(w, session.FromRequest(r), data, assertion.Response)
}

// login signs in whoever holds the passkey. A passkey is both factors, so
// no two-factor code is asked for after it.
func (p *passkeys) login(w http.ResponseWriter, r *http.Request) {
	s := session.FromRequest(r)

	// Only by an address that is somebody's. Through the renderer every
	// visitor arrives from loopback with no forwarded address, and one
	// bucket for all of them let ten junk posts a minute sign nobody in.
	// What is being limited is work, not guesses: an assertion is a
	// signature over this session's challenge.
	if ip := clientIP(r); !shared(ip) && !app.PasskeyLimit.Attempt("passkey-login:"+ip).Allowed {
		refuse(w, http.StatusTooManyRequests, "Too many attempts. Please try again in a minute.")
		return
	}

	parsed, data, ok := p.assertion(w, r, s)
	if !ok {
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
	if err != nil {
		refuse(w, http.StatusUnprocessableEntity, "This passkey could not sign you in.")
		return
	}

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

	answer(w, map[string]string{"redirect": intended(s, "/dashboard")})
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

	parsed, data, ok := p.assertion(w, r, s)
	if !ok {
		return
	}

	wu, err := app.ForWebAuthn(r.Context(), u)
	if err != nil {
		fail(w, err)
		return
	}

	credential, err := p.wa.ValidateLogin(wu, *data, parsed)
	if err != nil {
		refuse(w, http.StatusUnprocessableEntity, "This passkey could not confirm it is you.")
		return
	}

	if passkey, err := app.FindPasskey(r.Context(), credential.ID); err == nil && passkey != nil {
		_ = passkey.Used(r.Context(), credential)
	}

	s.Put("auth.password_confirmed_at", time.Now().Unix())
	answer(w, map[string]string{"redirect": intended(s, "/dashboard")})
}

func (p *passkeys) assertion(w http.ResponseWriter, r *http.Request, s *session.Session) (*protocol.ParsedCredentialAssertionData, *webauthn.SessionData, bool) {
	var body struct {
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		refuse(w, http.StatusBadRequest, "The request could not be read.")
		return nil, nil, false
	}

	data, ok := ceremony(w, s)
	if !ok {
		return nil, nil, false
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(body.Credential)
	if err != nil {
		refuse(w, http.StatusUnprocessableEntity, "The passkey's answer could not be read.")
		return nil, nil, false
	}

	return parsed, data, true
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

func intended(s *session.Session, fallback string) string {
	if to := s.PopString("url.intended"); to != "" {
		return to
	}

	return fallback
}

// clientIP is the visitor's address: the renderer's X-Forwarded-For when it
// forwarded the request, the connection's otherwise.
func clientIP(r *http.Request) string {
	if ip := rsckit.ClientIP(r.Context()); ip != "" {
		return ip
	}

	host := r.RemoteAddr
	if i := strings.LastIndexByte(host, ':'); i > 0 {
		host = host[:i]
	}

	return host
}

// shared reports whether an address is the renderer's own rather than a
// visitor's: loopback, or none at all.
func shared(address string) bool {
	ip := net.ParseIP(strings.Trim(address, "[]"))

	return ip == nil || ip.IsLoopback()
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
