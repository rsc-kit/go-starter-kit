package rsc

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
	"github.com/rsc-kit/go-starter-kit/auth"
	"github.com/rsc-kit/go-starter-kit/database"
	"github.com/rsc-kit/go-starter-kit/session"
)

const hostSecret = "testing"

// kit is the endpoint the renderer posts every rpc() and form to, over a
// database of its own.
func kit(t *testing.T) http.Handler {
	t.Helper()

	db, err := database.Open(filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	t.Setenv("APP_KEY", app.NewKey())
	if err := app.Configure(db); err != nil {
		t.Fatal(err)
	}
	app.Hash = auth.Hash{Cost: 4}
	session.Configure(db, false)

	// Counts of this test's own: every database numbers its users from one.
	for _, limit := range []*auth.RateLimiter{&app.LoginLimit, &app.TwoFactorLimit, &app.SensitiveLimit, &app.ResetLinkInterval, &app.ResetRequestLimit} {
		limit.Store = auth.NewMemoryRateLimitStore()
	}

	reg := rsckit.NewRegistry()
	Register(reg)

	h, err := rsckit.NewCallbackHandler(reg, hostSecret)
	if err != nil {
		t.Fatal(err)
	}

	return h
}

// browser is one visitor's: the address it is at, and the cookie it holds.
type browser struct {
	t      *testing.T
	kit    http.Handler
	ip     string
	cookie *http.Cookie
}

type answer struct {
	Status           int
	Error            string              `json:"error"`
	Redirect         string              `json:"redirect"`
	ValidationErrors map[string][]string `json:"validationErrors"`
	Result           json.RawMessage     `json:"result"`
}

// action submits a form to a server action, from the page at from.
func (v *browser) action(function, from string, fields any) answer {
	v.t.Helper()

	args := []any{}
	if fields != nil {
		args = append(args, fields)
	}
	body, _ := json.Marshal(map[string]any{"function": function, "args": args})

	r := httptest.NewRequest("POST", "/__rsc/host-call", bytes.NewReader(body))
	r.Header.Set(rsckit.SecretHeader, hostSecret)
	r.Header.Set(rsckit.ClientIPHeader, v.ip)
	page, _ := json.Marshal(map[string]any{"url": "http://localhost:3000" + from, "params": map[string]string{}})
	r.Header.Set(rsckit.PageHeader, string(page))
	if v.cookie != nil {
		r.AddCookie(v.cookie)
	}

	w := httptest.NewRecorder()
	v.kit.ServeHTTP(w, r)

	for _, c := range w.Result().Cookies() {
		if c.Name == session.CookieName {
			v.cookie = c
		}
	}

	out := answer{Status: w.Code}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		v.t.Fatalf("%s answered %d %s", function, w.Code, w.Body.String())
	}

	return out
}

// status is what the last action left for the next page, read once.
func (v *browser) status() string {
	a := v.action("Shared.status", "/", nil)

	var status string
	_ = json.Unmarshal(a.Result, &status)

	return status
}

const password = "correct-horse-battery"

// signedUp is a visitor at ip, signed in to a verified account of their own.
func signedUp(t *testing.T, h http.Handler, ip string) (*browser, *app.User) {
	t.Helper()
	ctx := context.Background()

	u, err := app.CreateUser(ctx, "Ada", "ada-"+auth.GenerateToken(4)+"@example.com", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.MarkEmailVerified(ctx); err != nil {
		t.Fatal(err)
	}

	v := &browser{t: t, kit: h, ip: ip}
	if a := v.action("Session.store", "/login", map[string]string{"email": u.Email, "password": password}); a.Redirect != "/dashboard" {
		t.Fatalf("sign in: %+v", a)
	}

	return v, u
}

// mailed collects who is sent a reset link, in place of sending one.
func mailed(t *testing.T) func() []string {
	t.Helper()

	var (
		mu   sync.Mutex
		sent []string
	)

	send := sendPasswordResetLink
	sendPasswordResetLink = func(u *app.User) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, u.Email)

		return nil
	}
	t.Cleanup(func() { sendPasswordResetLink = send })

	return func() []string {
		// The mail goes out behind the answer.
		time.Sleep(50 * time.Millisecond)

		mu.Lock()
		defer mu.Unlock()

		return append([]string{}, sent...)
	}
}

func TestAResetLinkIsAnsweredTheSameForAnyAddress(t *testing.T) {
	h := kit(t)
	sent := mailed(t)

	u, err := app.CreateUser(context.Background(), "Ada", "ada@example.com", password)
	if err != nil {
		t.Fatal(err)
	}

	ask := func(email string) (answer, string) {
		v := &browser{t: t, kit: h, ip: "203.0.113.40"}
		a := v.action("Password.email", "/forgot-password", map[string]string{"email": email})

		return a, v.status()
	}

	known, knownStatus := ask(u.Email)
	unknown, unknownStatus := ask("nobody@example.com")
	// Asked again within the minute: no second mail, and no saying so.
	again, againStatus := ask(u.Email)

	for name, got := range map[string]answer{"an account": known, "no account": unknown, "an account, again": again} {
		if got.Status != http.StatusOK || got.Redirect != "/forgot-password" || len(got.ValidationErrors) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for name, status := range map[string]string{"an account": knownStatus, "no account": unknownStatus, "an account, again": againStatus} {
		if status != "We have emailed your password reset link." {
			t.Errorf("%s: status %q", name, status)
		}
	}

	if got := sent(); len(got) != 1 || got[0] != u.Email {
		t.Fatalf("mailed %v", got)
	}
}

func TestResetLinksAreLimitedByAddressBeforeAnyoneIsLookedUp(t *testing.T) {
	h := kit(t)
	sent := mailed(t)

	v := &browser{t: t, kit: h, ip: "203.0.113.41"}
	for i := range app.ResetRequestLimit.MaxAttempts {
		if a := v.action("Password.email", "/forgot-password", map[string]string{"email": "nobody@example.com"}); a.Redirect != "/forgot-password" {
			t.Fatalf("request %d: %+v", i+1, a)
		}
	}

	// The seventh in a minute, for an account that exists: refused, unsent.
	u, err := app.CreateUser(context.Background(), "Ada", "ada@example.com", password)
	if err != nil {
		t.Fatal(err)
	}

	a := v.action("Password.email", "/forgot-password", map[string]string{"email": u.Email})
	if a.Status != http.StatusTooManyRequests || a.Error != "Too many attempts. Please try again in a minute." {
		t.Fatalf("past the limit: %+v", a)
	}
	if got := sent(); len(got) != 0 {
		t.Fatalf("mailed %v", got)
	}

	// Someone elsewhere is not kept waiting by it.
	elsewhere := &browser{t: t, kit: h, ip: "203.0.113.42"}
	if a := elsewhere.action("Password.email", "/forgot-password", map[string]string{"email": u.Email}); a.Redirect != "/forgot-password" {
		t.Fatalf("from another address: %+v", a)
	}
	if got := sent(); len(got) != 1 {
		t.Fatalf("mailed %v", got)
	}
}

func TestConfirmingThePasswordIsLimited(t *testing.T) {
	h := kit(t)
	v, _ := signedUp(t, h, "203.0.113.43")

	for i := range app.SensitiveLimit.MaxAttempts {
		a := v.action("Password.confirm", "/user/confirm-password", map[string]string{"password": "a-guess"})
		if a.Status != http.StatusUnprocessableEntity || a.ValidationErrors["password"][0] != "The provided password was incorrect." {
			t.Fatalf("guess %d: %+v", i+1, a)
		}
	}

	// Even the right one, once the tries are spent.
	a := v.action("Password.confirm", "/user/confirm-password", map[string]string{"password": password})
	if a.Status != http.StatusUnprocessableEntity || len(a.ValidationErrors["password"]) != 1 || a.Redirect != "" {
		t.Fatalf("past the limit: %+v", a)
	}
	if got := a.ValidationErrors["password"][0]; len(got) < 18 || got[:18] != "Too many attempts." {
		t.Fatalf("past the limit: %q", got)
	}
}

func TestDeletingTheAccountIsLimited(t *testing.T) {
	h := kit(t)
	v, u := signedUp(t, h, "203.0.113.44")

	for i := range app.SensitiveLimit.MaxAttempts {
		a := v.action("Settings.Profile.destroy", "/settings/profile", map[string]string{"password": "a-guess"})
		if a.Status != http.StatusUnprocessableEntity || a.ValidationErrors["password"][0] != "The password is incorrect." {
			t.Fatalf("guess %d: %+v", i+1, a)
		}
	}

	a := v.action("Settings.Profile.destroy", "/settings/profile", map[string]string{"password": password})
	if a.Redirect != "" || len(a.ValidationErrors["password"]) != 1 {
		t.Fatalf("past the limit: %+v", a)
	}

	if still, err := app.FindUser(context.Background(), u.ID); err != nil || still == nil {
		t.Fatalf("the account is gone: %v", err)
	}
}

func TestSigningInGoesWhereTheVisitorWasOnlyOnThisSite(t *testing.T) {
	h := kit(t)
	ctx := context.Background()

	u, err := app.CreateUser(ctx, "Ada", "ada-"+auth.GenerateToken(4)+"@example.com", password)
	if err != nil {
		t.Fatal(err)
	}

	for intended, want := range map[string]string{
		"/settings/profile": "/settings/profile",
		"//evil.com":        "/dashboard",
		`/\evil.com`:        "/dashboard",
		"https://evil.com":  "/dashboard",
	} {
		loaded, err := session.Manager.Load(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		session.Manager.Put(loaded, "url.intended", intended)
		token, _, err := session.Manager.Commit(loaded)
		if err != nil {
			t.Fatal(err)
		}

		v := &browser{t: t, kit: h, ip: "203.0.113.50", cookie: &http.Cookie{Name: session.CookieName, Value: token}}
		if a := v.action("Session.store", "/login", map[string]string{"email": u.Email, "password": password}); a.Redirect != want {
			t.Errorf("intended %q: redirected to %q, want %q", intended, a.Redirect, want)
		}
	}
}
