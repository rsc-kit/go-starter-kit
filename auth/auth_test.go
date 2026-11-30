package auth

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

type testUser struct{ id, email, hash string }

type memSession struct {
	data     map[string]any
	renewed  int
	gone     bool
	remember bool
}

func (m *memSession) GetString(k string) string { s, _ := m.data[k].(string); return s }
func (m *memSession) Put(k string, v any)       { m.data[k] = v }
func (m *memSession) Remove(k string)           { delete(m.data, k) }
func (m *memSession) Renew() error              { m.renewed++; return nil }
func (m *memSession) Destroy() error            { m.data = map[string]any{}; m.gone = true; return nil }
func (m *memSession) Remember(r bool)           { m.remember = r }

func testAuth(t *testing.T) (*Auth[testUser], testUser) {
	t.Helper()
	h := Hash{Cost: 4}
	hash, err := h.Make("secret-password")
	if err != nil {
		t.Fatal(err)
	}
	ada := testUser{id: "1", email: "ada@example.com", hash: hash}

	return New(Config[testUser]{
		Hash: h,
		ResolveUser: func(_ context.Context, id string) (testUser, bool, error) {
			return ada, id == ada.id, nil
		},
		ResolveUserByCredentials: func(_ context.Context, c map[string]string) (testUser, bool, error) {
			if _, leaked := c["password"]; leaked {
				t.Fatal("the lookup was handed the password")
			}
			return ada, c["email"] == ada.email, nil
		},
		ID:           func(u testUser) string { return u.id },
		PasswordHash: func(u testUser) string { return u.hash },
	}), ada
}

func TestAttemptSaysWhyAndSignsIn(t *testing.T) {
	a, _ := testAuth(t)

	for _, c := range []struct {
		email, password string
		want            AttemptFailure
	}{
		{"nobody@example.com", "secret-password", NoUser},
		{"ada@example.com", "wrong", BadPassword},
	} {
		s := &memSession{data: map[string]any{}}
		r, err := a.For(context.Background(), s).AttemptWithReason(map[string]string{"email": c.email, "password": c.password})
		if err != nil || r.OK || r.Failure != c.want || s.renewed != 0 {
			t.Errorf("%s: %+v %v", c.email, r, err)
		}
	}

	s := &memSession{data: map[string]any{}}
	i := a.For(context.Background(), s)
	ok, err := i.Attempt(map[string]string{"email": "ada@example.com", "password": "secret-password"}, LoginOptions{Remember: true})
	if !ok || err != nil || s.renewed != 1 || !s.remember || i.ID() != "1" {
		t.Fatalf("ok %v err %v session %+v", ok, err, s)
	}

	if err := i.Logout(); err != nil || !s.gone {
		t.Fatal("logout kept the session")
	}
	if ok, _ := a.For(context.Background(), s).Check(); ok {
		t.Fatal("still signed in")
	}
}

func TestLongPasswordsDifferPastByte72(t *testing.T) {
	h := Hash{Cost: 4}
	long := strings.Repeat("a", 80)
	hash, _ := h.Make(long)

	if !h.Verify(long, hash) || h.Verify(strings.Repeat("a", 72)+"bbbbbbbb", hash) {
		t.Fatal("bcrypt cut the password at 72 bytes")
	}
}

func TestTokenVerifierBindsPurposeAndExpires(t *testing.T) {
	reset := TokenVerifier{Secret: []byte("k"), Purpose: "password-reset"}
	verify := TokenVerifier{Secret: []byte("k"), Purpose: "email-verification"}

	token := reset.CreateToken("42")
	if got, ok := reset.VerifyToken(token); !ok || got.UserID != "42" {
		t.Fatalf("%+v %v", got, ok)
	}
	if _, ok := verify.VerifyToken(token); ok {
		t.Fatal("a reset token verified an email")
	}
	if _, ok := reset.VerifyToken(token[:len(token)-1] + "0"); ok {
		t.Fatal("an altered token verified")
	}
	if _, ok := (TokenVerifier{Secret: []byte("k"), Purpose: "password-reset", Expiry: time.Nanosecond}).VerifyToken(token); ok {
		t.Fatal("an expired token verified")
	}
}

func TestTOTPRefusesAReplay(t *testing.T) {
	totp := TOTP{}
	secret := totp.GenerateSecret()
	code := totp.Code(secret, time.Now())

	ok, counter := totp.Verify(code, secret, -1)
	if !ok {
		t.Fatal("the current code was refused")
	}
	if again, _ := totp.Verify(code, secret, counter); again {
		t.Fatal("the same code was accepted twice")
	}
	if wrong, _ := totp.Verify("000000", secret, -1); wrong && code != "000000" {
		t.Fatal("a wrong code was accepted")
	}
	if !strings.HasPrefix(totp.GenerateQRURI(secret, "rsc-kit", "ada@example.com"), "otpauth://totp/rsc-kit:ada@example.com?") {
		t.Fatal(totp.GenerateQRURI(secret, "rsc-kit", "ada@example.com"))
	}
}

func TestRecoveryCodesAreGoodOnce(t *testing.T) {
	codes := GenerateRecoveryCodes(8)
	if len(codes) != 8 || len(codes[0]) != 21 {
		t.Fatal(codes)
	}

	r := VerifyRecoveryCode(codes[3], codes)
	if !r.Valid || len(r.Remaining) != 7 || VerifyRecoveryCode(codes[3], r.Remaining).Valid {
		t.Fatalf("%+v", r)
	}
}

func TestRateLimiter(t *testing.T) {
	l := RateLimiter{MaxAttempts: 2, Window: time.Minute, Store: NewMemoryRateLimitStore()}
	l.Attempt("k")
	l.Attempt("k")
	if r := l.Attempt("k"); r.Allowed || r.Remaining != 0 {
		t.Fatalf("%+v", r)
	}
	l.Reset("k")
	if !l.Attempt("k").Allowed {
		t.Fatal("reset kept the count")
	}
}

func TestAFullRateLimitStoreRefusesNewKeysRatherThanForgetLiveOnes(t *testing.T) {
	m := NewMemoryRateLimitStore()
	m.capacity = 100
	l := RateLimiter{MaxAttempts: 5, Window: time.Minute, Store: m}

	// Someone being limited, then a flood of keys nobody will use again.
	for range 5 {
		l.Attempt("victim")
	}
	for i := range m.capacity {
		l.Attempt("made-up:" + strconv.Itoa(i))
	}

	if len(m.windows) != m.capacity {
		t.Fatalf("%d windows held, past a capacity of %d", len(m.windows), m.capacity)
	}
	if r := l.Attempt("victim"); r.Allowed {
		t.Fatal("the flood erased the count of the one being limited")
	}
	if r := l.Attempt("newcomer"); r.Allowed || r.Remaining != 0 {
		t.Fatalf("a new key in a full store of live windows: %+v", r)
	}

	// A full store does not scan for every new key: the next scan waits for
	// the earliest window to end.
	if !m.scanAfter.After(time.Now()) {
		t.Fatalf("next scan at %s: every new key would walk the whole map", m.scanAfter)
	}
}

func TestAFullRateLimitStoreLetsExpiredWindowsGoFirst(t *testing.T) {
	m := NewMemoryRateLimitStore()
	m.capacity = 100

	m.Increment("live", time.Minute)
	for i := range m.capacity - 1 {
		m.Increment("gone:"+strconv.Itoa(i), time.Nanosecond)
	}
	time.Sleep(time.Millisecond)

	if count, _ := m.Increment("newcomer", time.Minute); count != 1 {
		t.Fatalf("a new key with expired windows to spare: count %d", count)
	}
	if len(m.windows) != 2 {
		t.Fatalf("%d windows held: the expired ones stayed", len(m.windows))
	}
	if m.Attempts("live") != 1 {
		t.Fatal("a live window was dropped")
	}
}

func TestTooManyCountsNothing(t *testing.T) {
	l := RateLimiter{MaxAttempts: 2, Window: time.Minute, Store: NewMemoryRateLimitStore()}
	for range 5 {
		if l.TooMany("k") {
			t.Fatal("looking counted")
		}
	}

	l.Attempt("k")
	l.Attempt("k")
	if !l.TooMany("k") {
		t.Fatal("two attempts of two are not at the limit")
	}
}

func TestEncryptRoundTrip(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	sealed, err := Encrypt("JBSWY3DPEHPK3PXP", key)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := Decrypt(sealed, key); err != nil || plain != "JBSWY3DPEHPK3PXP" {
		t.Fatal(plain, err)
	}
	if _, err := Decrypt(sealed, []byte(strings.Repeat("x", 32))); err == nil {
		t.Fatal("opened under the wrong key")
	}
}
