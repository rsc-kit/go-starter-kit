package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rsc-kit/go-starter-kit/app"
	"github.com/rsc-kit/go-starter-kit/auth"
	"github.com/rsc-kit/go-starter-kit/database"
	"github.com/rsc-kit/go-starter-kit/session"
)

// kit is the browser routes over a database of their own.
func kit(t *testing.T) http.Handler {
	t.Helper()

	db, err := database.Open(filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	t.Setenv("APP_KEY", app.NewKey())
	t.Setenv("APP_URL", "http://localhost:3000")
	if err := app.Configure(db); err != nil {
		t.Fatal(err)
	}
	app.Hash = auth.Hash{Cost: 4}
	session.Configure(db, false)

	mux := http.NewServeMux()
	if err := Routes(mux); err != nil {
		t.Fatal(err)
	}

	return mux
}

func someone(t *testing.T) *app.User {
	t.Helper()

	u, err := app.CreateUser(context.Background(), "Ada", "ada-"+auth.GenerateToken(4)+"@example.com", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}

	return u
}

// signedInCookie is the cookie of a session u is signed in on, their
// password confirmed at confirmedAt - never, when that is zero.
func signedInCookie(t *testing.T, u *app.User, confirmedAt time.Time) *http.Cookie {
	t.Helper()

	ctx, err := session.Manager.Load(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}

	s := session.FromRequest(httptest.NewRequest("GET", "/", nil).WithContext(ctx))
	if err := app.Auth.For(ctx, s).Login(u); err != nil {
		t.Fatal(err)
	}
	app.Stamp(s, u)
	if !confirmedAt.IsZero() {
		s.Put("auth.password_confirmed_at", confirmedAt.Unix())
	}

	token, _, err := session.Manager.Commit(ctx)
	if err != nil {
		t.Fatal(err)
	}

	return &http.Cookie{Name: session.CookieName, Value: token}
}

type reply struct {
	status  int
	body    map[string]json.RawMessage
	cookies []*http.Cookie
}

func (r reply) message() string {
	var m string
	_ = json.Unmarshal(r.body["message"], &m)

	return m
}

// ask sends one request as the renderer would: from loopback, with the
// visitor's address forwarded when there is one.
func ask(t *testing.T, h http.Handler, method, path string, body any, forwardedFor string, cookies ...*http.Cookie) reply {
	t.Helper()

	var raw bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&raw).Encode(body); err != nil {
			t.Fatal(err)
		}
	}

	r := httptest.NewRequest(method, path, &raw)
	r.RemoteAddr = "127.0.0.1:51234"
	if forwardedFor != "" {
		r.Header.Set("X-Forwarded-For", forwardedFor)
	}
	for _, c := range cookies {
		if c != nil {
			r.AddCookie(c)
		}
	}

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	out := reply{status: w.Code, cookies: w.Result().Cookies()}
	_ = json.Unmarshal(w.Body.Bytes(), &out.body)

	return out
}

func sessionCookie(r reply) *http.Cookie {
	for _, c := range r.cookies {
		if c.Name == session.CookieName {
			return c
		}
	}

	return nil
}

func TestClientIPBelievesAForwardedAddressOnlyFromLoopback(t *testing.T) {
	for _, c := range []struct {
		peer, forwarded, want string
		known                 bool
	}{
		// The renderer, passing on what its own proxy wrote.
		{"127.0.0.1:4000", "203.0.113.7", "203.0.113.7", true},
		{"[::1]:4000", "203.0.113.7, 10.0.0.1", "203.0.113.7", true},
		// The renderer with nothing in front of it: the visitor's address
		// is not known.
		{"127.0.0.1:4000", "", "127.0.0.1", false},
		{"127.0.0.1:4000", "not an address", "127.0.0.1", false},
		// Anyone else chooses the header, and is not believed.
		{"198.51.100.9:4000", "203.0.113.7", "198.51.100.9", true},
		{"[2001:db8::1]:4000", "203.0.113.7", "2001:db8::1", true},
	} {
		r := httptest.NewRequest("POST", "/passkeys/login", nil)
		r.RemoteAddr = c.peer
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
		}

		if got, known := clientIP(r); got != c.want || known != c.known {
			t.Errorf("peer %s forwarding %q: %s (known %v), want %s (known %v)", c.peer, c.forwarded, got, known, c.want, c.known)
		}
	}
}

func TestAPasskeyIsAddedOnlyWithThePasswordConfirmed(t *testing.T) {
	h := kit(t)
	u := someone(t)

	for name, cookie := range map[string]*http.Cookie{
		"never confirmed":        signedInCookie(t, u, time.Time{}),
		"confirmed too long ago": signedInCookie(t, u, time.Now().Add(-4*time.Hour)),
	} {
		for _, step := range []struct{ method, path string }{{"GET", "/user/passkeys/options"}, {"POST", "/user/passkeys"}} {
			r := ask(t, h, step.method, step.path, map[string]any{"name": "Laptop", "credential": map[string]any{}}, "", cookie)
			if r.status != http.StatusForbidden || r.message() != "Confirm your password to add a passkey." {
				t.Errorf("%s, %s %s: %d %q", name, step.method, step.path, r.status, r.message())
			}
		}
	}

	if r := ask(t, h, "GET", "/user/passkeys/options", nil, ""); r.status != http.StatusUnauthorized {
		t.Errorf("a guest: %d", r.status)
	}

	r := ask(t, h, "GET", "/user/passkeys/options", nil, "", signedInCookie(t, u, time.Now()))
	if r.status != http.StatusOK || r.body["options"] == nil {
		t.Fatalf("confirmed just now: %d %s", r.status, r.message())
	}
}

func TestAGuestsPasskeyChallengeWritesNoSession(t *testing.T) {
	h := kit(t)

	for range 3 {
		r := ask(t, h, "GET", "/passkeys/login/options", nil, "")
		if r.status != http.StatusOK || cookieNamed(r, loginCookieName) == nil {
			t.Fatalf("%d, challenge cookie %v", r.status, cookieNamed(r, loginCookieName))
		}
		if c := sessionCookie(r); c != nil {
			t.Fatalf("asking for a challenge started a session: %v", c)
		}
		if c := cookieNamed(r, loginCookieName); c.MaxAge != int(ceremonyTimeout/time.Second) || !c.HttpOnly || c.Path != "/passkeys/login" {
			t.Fatalf("challenge cookie %+v", c)
		}
	}

	var rows int
	if err := app.DB.QueryRow(`SELECT count(*) FROM sessions`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("%d session rows for three guests' challenges", rows)
	}
}

func TestAChallengeCookieThisAppDidNotSignIsRefused(t *testing.T) {
	h := kit(t)
	a := passkeyFor(t, someone(t), 5)
	a.counter = 6

	begun := ask(t, h, "GET", "/passkeys/login/options", nil, "")

	var options struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(begun.body["options"], &options)

	// The same challenge, with a signature of someone else's making.
	forged := *cookieNamed(begun, loginCookieName)
	payload, _, _ := strings.Cut(forged.Value, ".")
	forged.Value = payload + "." + auth.SignData(loginPurpose+payload, []byte("not the app key"))

	for name, c := range map[string]*http.Cookie{"forged": &forged, "none": nil} {
		r := ask(t, h, "POST", "/passkeys/login", map[string]any{"credential": a.answer(t, options.Challenge)}, "", c)
		if r.status != http.StatusUnprocessableEntity || r.message() != "The passkey request expired. Please try again." {
			t.Fatalf("%s: %d %q", name, r.status, r.message())
		}
	}
}

func cookieNamed(r reply, name string) *http.Cookie {
	for _, c := range r.cookies {
		if c.Name == name {
			return c
		}
	}

	return nil
}

// authenticator is a passkey as a device holds it: the key, and a counter.
type authenticator struct {
	key     *ecdsa.PrivateKey
	id      []byte
	user    *app.User
	counter uint32
}

// passkeyFor registers a passkey for u whose counter the server has at kept.
func passkeyFor(t *testing.T, u *app.User, kept uint32) *authenticator {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	public, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256),
		XCoord:        key.X.FillBytes(make([]byte, 32)),
		YCoord:        key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}

	a := &authenticator{key: key, id: make([]byte, 16), user: u, counter: kept}
	_, _ = rand.Read(a.id)

	err = app.CreatePasskey(context.Background(), u.ID, "Test key", &webauthn.Credential{
		ID:            a.id,
		PublicKey:     public,
		Flags:         webauthn.CredentialFlags{UserPresent: true, UserVerified: true},
		Authenticator: webauthn.Authenticator{SignCount: kept},
	})
	if err != nil {
		t.Fatal(err)
	}

	return a
}

// answer is the credential the browser posts for a challenge, signed at the
// authenticator's counter.
func (a *authenticator) answer(t *testing.T, challenge string) map[string]any {
	t.Helper()

	client, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": challenge, "origin": app.URL})

	rp := sha256.Sum256([]byte("localhost"))
	data := append(rp[:], 0x05) // user present, user verified
	data = binary.BigEndian.AppendUint32(data, a.counter)

	hashed := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, data...), hashed[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	b64 := base64.RawURLEncoding.EncodeToString

	return map[string]any{
		"id":    b64(a.id),
		"rawId": b64(a.id),
		"type":  "public-key",
		"response": map[string]string{
			"authenticatorData": b64(data),
			"clientDataJSON":    b64(client),
			"signature":         b64(signature),
			"userHandle":        b64([]byte(strconv.FormatInt(a.user.ID, 10))),
		},
	}
}

// signIn runs one login ceremony from an address.
func (a *authenticator) signIn(t *testing.T, h http.Handler, from string) reply {
	t.Helper()

	begun := ask(t, h, "GET", "/passkeys/login/options", nil, from)

	var options struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(begun.body["options"], &options); err != nil || options.Challenge == "" {
		t.Fatalf("no challenge: %d %v", begun.status, err)
	}

	return ask(t, h, "POST", "/passkeys/login", map[string]any{"credential": a.answer(t, options.Challenge)}, from, cookieNamed(begun, loginCookieName))
}

func TestAPasskeySignsInAndItsCounterMovesOn(t *testing.T) {
	h := kit(t)
	a := passkeyFor(t, someone(t), 5)

	a.counter = 6
	if r := a.signIn(t, h, "203.0.113.20"); r.status != http.StatusOK || string(r.body["redirect"]) != `"/dashboard"` {
		t.Fatalf("%d %s", r.status, r.message())
	}

	kept, err := app.FindPasskey(context.Background(), a.id)
	if err != nil || kept.Credential.Authenticator.SignCount != 6 || kept.LastUsedAt == nil {
		t.Fatalf("kept %+v, %v", kept, err)
	}
}

func TestAPasskeyWhoseCounterWentBackwardsIsRefused(t *testing.T) {
	h := kit(t)
	a := passkeyFor(t, someone(t), 5)

	// A copy of the passkey, behind the one that was last used.
	a.counter = 3
	r := a.signIn(t, h, "203.0.113.21")
	if r.status != http.StatusUnprocessableEntity || r.message() != "This passkey could not sign you in." {
		t.Fatalf("%d %q", r.status, r.message())
	}

	kept, err := app.FindPasskey(context.Background(), a.id)
	if err != nil || kept.Credential.Authenticator.SignCount != 5 || kept.LastUsedAt != nil {
		t.Fatalf("the refused answer was recorded: %+v, %v", kept, err)
	}

	// The one that is ahead still signs in.
	a.counter = 6
	if r := a.signIn(t, h, "203.0.113.21"); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.message())
	}
}

func TestPasskeyLoginIsLimitedByThePasskeyAndTheAddress(t *testing.T) {
	h := kit(t)
	a := passkeyFor(t, someone(t), 5)
	other := passkeyFor(t, someone(t), 5)

	// Behind the counter: every one of these is refused on its merits.
	a.counter, other.counter = 1, 1

	for i := range app.PasskeyLimit.MaxAttempts {
		if r := a.signIn(t, h, "203.0.113.30"); r.status != http.StatusUnprocessableEntity {
			t.Fatalf("attempt %d: %d %s", i+1, r.status, r.message())
		}
	}

	r := a.signIn(t, h, "203.0.113.30")
	if r.status != http.StatusTooManyRequests || r.message() != "Too many attempts. Please try again in a minute." {
		t.Fatalf("past the limit: %d %q", r.status, r.message())
	}

	// Nobody else is kept out by it: not that passkey from another address,
	// not another passkey from that address.
	if r := a.signIn(t, h, "203.0.113.31"); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("the same passkey from elsewhere: %d", r.status)
	}
	if r := other.signIn(t, h, "203.0.113.30"); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("another passkey from there: %d", r.status)
	}
}

func TestOnlyAFailedPasskeyAnswerCounts(t *testing.T) {
	h := kit(t)
	a := passkeyFor(t, someone(t), 5)

	// Signing in is not trying: more than the limit in a minute, each one
	// good, from one place.
	for i := range app.PasskeyLimit.MaxAttempts + 2 {
		a.counter++
		if r := a.signIn(t, h, "203.0.113.40"); r.status != http.StatusOK {
			t.Fatalf("sign-in %d: %d %s", i+1, r.status, r.message())
		}
	}

	// Someone elsewhere with the passkey's ID and none of its key fails, and
	// keeps its owner out of nothing.
	stranger := &authenticator{id: a.id, user: a.user, counter: a.counter + 1}
	stranger.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for range app.PasskeyLimit.MaxAttempts + 2 {
		_ = stranger.signIn(t, h, "198.51.100.66")
	}
	if r := stranger.signIn(t, h, "198.51.100.66"); r.status != http.StatusTooManyRequests {
		t.Fatalf("the stranger past the limit: %d %s", r.status, r.message())
	}

	a.counter++
	if r := a.signIn(t, h, "203.0.113.40"); r.status != http.StatusOK {
		t.Fatalf("the owner, after a stranger's failures: %d %s", r.status, r.message())
	}
}

func TestWithNoAddressKnownPasskeyFailuresAreCountedByThePasskey(t *testing.T) {
	h := kit(t)
	a := passkeyFor(t, someone(t), 5)
	other := passkeyFor(t, someone(t), 5)
	a.counter = 1

	// No forwarded address: every request is the renderer's, from loopback.
	for range app.PasskeyLimit.MaxAttempts {
		_ = a.signIn(t, h, "")
	}
	if r := a.signIn(t, h, ""); r.status != http.StatusTooManyRequests {
		t.Fatalf("past the limit: %d %s", r.status, r.message())
	}

	// Not every visitor at once: the renderer's address is everyone's.
	other.counter = 6
	if r := other.signIn(t, h, ""); r.status != http.StatusOK {
		t.Fatalf("another passkey, also from loopback: %d %s", r.status, r.message())
	}
}

func TestConfirmingWithAPasskeyRecordsItsUse(t *testing.T) {
	h := kit(t)
	u := someone(t)
	a := passkeyFor(t, u, 5)
	cookie := signedInCookie(t, u, time.Time{})

	confirm := func() reply {
		begun := ask(t, h, "GET", "/passkeys/confirm/options", nil, "", cookie)

		var options struct {
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(begun.body["options"], &options); err != nil || options.Challenge == "" {
			t.Fatalf("no challenge: %d %v", begun.status, err)
		}

		return ask(t, h, "POST", "/passkeys/confirm", map[string]any{"credential": a.answer(t, options.Challenge)}, "", cookie)
	}

	a.counter = 3
	if r := confirm(); r.status != http.StatusUnprocessableEntity || r.message() != "This passkey could not confirm it is you." {
		t.Fatalf("a counter that went backwards: %d %q", r.status, r.message())
	}

	a.counter = 6
	if r := confirm(); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.message())
	}

	kept, err := app.FindPasskey(context.Background(), a.id)
	if err != nil || kept.Credential.Authenticator.SignCount != 6 {
		t.Fatalf("kept %+v, %v", kept, err)
	}

	// With the passkeys table gone the use cannot be recorded, and the
	// answer does not count: it was let through with the error dropped.
	stale := signedInCookie(t, u, time.Time{})
	cookie = stale
	begun := ask(t, h, "GET", "/passkeys/confirm/options", nil, "", cookie)

	var options struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(begun.body["options"], &options)

	a.counter = 7
	credential := a.answer(t, options.Challenge)

	if _, err := app.DB.Exec(`CREATE TRIGGER no_use BEFORE UPDATE ON passkeys BEGIN SELECT RAISE(ABORT, 'read only'); END`); err != nil {
		t.Fatal(err)
	}

	if r := ask(t, h, "POST", "/passkeys/confirm", map[string]any{"credential": credential}, "", cookie); r.status != http.StatusInternalServerError {
		t.Fatalf("a use that could not be recorded: %d %s", r.status, r.message())
	}
}
