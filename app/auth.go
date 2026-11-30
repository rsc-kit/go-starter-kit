package app

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rsc-kit/go-starter-kit/auth"
	"github.com/rsc-kit/go-starter-kit/mail"
)

// Auth signs users in and out: Auth.For(ctx, session).
var Auth = auth.New(auth.Config[*User]{
	Hash: Hash,
	ResolveUser: func(ctx context.Context, id string) (*User, bool, error) {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return nil, false, nil
		}
		u, err := FindUser(ctx, n)

		return u, u != nil, err
	},
	ResolveUserByCredentials: func(ctx context.Context, c map[string]string) (*User, bool, error) {
		u, err := FindUserByEmail(ctx, c["email"])

		return u, u != nil, err
	},
	ID:           func(u *User) string { return u.Key() },
	PasswordHash: func(u *User) string { return u.password },
})

// A session remembers the password it was signed in under, and is a guest's
// once the user's is another: changing or resetting a password signs every
// other session out, as Laravel's AuthenticateSession does. The one that made
// the change is stamped again and stays.

// passwordStamp is the session key the fingerprint is kept under.
const passwordStamp = "auth.password"

// Stamped is the part of a session the stamp needs.
type Stamped interface {
	GetString(key string) string
	Put(key string, value any)
}

// Stamp records u's present password on the session.
func Stamp(s Stamped, u *User) { s.Put(passwordStamp, u.Fingerprint()) }

// Current says whether the session was signed in under u's present password.
func Current(s Stamped, u *User) bool {
	return auth.TimingSafeEqual(s.GetString(passwordStamp), u.Fingerprint())
}

// Limits on what can be tried: the same as Fortify's, so the Laravel kit and
// this one turn a visitor away at the same point.
var (
	LoginLimit        = auth.RateLimiter{MaxAttempts: 5, Window: time.Minute}
	TwoFactorLimit    = auth.RateLimiter{MaxAttempts: 5, Window: time.Minute}
	PasskeyLimit      = auth.RateLimiter{MaxAttempts: 10, Window: time.Minute}
	SensitiveLimit    = auth.RateLimiter{MaxAttempts: 6, Window: time.Minute}
	ResetLinkInterval = auth.RateLimiter{MaxAttempts: 1, Window: time.Minute}
	ResetRequestLimit = auth.RateLimiter{MaxAttempts: 6, Window: time.Minute}
)

// PasswordResets signs the token in a reset link: good for an hour, and only
// until the password changes.
func PasswordResets() auth.TokenVerifier {
	return auth.TokenVerifier{Secret: Key, Purpose: "password-reset", Expiry: time.Hour}
}

// EmailVerifications signs the token in a verification link, for the email
// it was sent to.
func EmailVerifications() auth.TokenVerifier {
	return auth.TokenVerifier{Secret: Key, Purpose: "email-verification", Expiry: time.Hour}
}

// SendPasswordResetLink emails u a link to /reset-password/{token}.
func SendPasswordResetLink(u *User) error {
	token := PasswordResets().CreateToken(u.Key() + "|" + u.Fingerprint())
	link := URL + "/reset-password/" + url.PathEscape(token) + "?" + url.Values{"email": {u.Email}}.Encode()

	return mail.Send(mail.Message{
		To:      u.Email,
		Subject: "Reset Password Notification",
		Body: "You are receiving this email because we received a password reset request for your account.\n\n" +
			"Reset Password: " + link + "\n\n" +
			"This password reset link will expire in 60 minutes.\n\n" +
			"If you did not request a password reset, no further action is required.",
	})
}

// UserForReset is who a reset token was made for, if it still holds for
// email.
func UserForReset(ctx context.Context, token, email string) (*User, error) {
	t, ok := PasswordResets().VerifyToken(token)
	if !ok {
		return nil, nil
	}

	id, fingerprint, _ := strings.Cut(t.UserID, "|")
	n, _ := strconv.ParseInt(id, 10, 64)

	u, err := FindUser(ctx, n)
	if err != nil || u == nil {
		return nil, err
	}

	if !strings.EqualFold(u.Email, strings.TrimSpace(email)) || !auth.TimingSafeEqual(u.Fingerprint(), fingerprint) {
		return nil, nil
	}

	return u, nil
}

// SendEmailVerification emails u a link that proves they own their email.
func SendEmailVerification(u *User) error {
	token := EmailVerifications().CreateToken(u.Key() + "|" + strings.ToLower(u.Email))

	return mail.Send(mail.Message{
		To:      u.Email,
		Subject: "Verify Email Address",
		Body: "Please click the link below to verify your email address.\n\n" +
			"Verify Email Address: " + URL + "/auth/verify-email/" + url.PathEscape(token) + "\n\n" +
			"If you did not create an account, no further action is required.",
	})
}

// VerifyEmail marks u verified if token was made for u at their current
// email.
func VerifyEmail(ctx context.Context, u *User, token string) (bool, error) {
	t, ok := EmailVerifications().VerifyToken(token)
	if !ok || t.UserID != u.Key()+"|"+strings.ToLower(u.Email) {
		return false, nil
	}

	if u.EmailVerifiedAt != nil {
		return true, nil
	}

	return true, u.MarkEmailVerified(ctx)
}

// Intended is where the visitor was going before they were sent to sign in
// or confirm their password, or fallback - and fallback too when what was
// kept is not a path on this site. A post-login redirect is where an open
// redirect hides: //evil.com and /\evil.com both start with a slash, and a
// browser reads both as another host.
func Intended(s interface{ PopString(string) string }, fallback string) string {
	if to := s.PopString("url.intended"); LocalPath(to) {
		return to
	}

	return fallback
}

// LocalPath reports a path on this site: one slash, then not another or a
// backslash, no scheme or host, and nothing a browser strips before reading
// it (a tab or newline turns "/\t/evil.com" into "//evil.com").
func LocalPath(to string) bool {
	if len(to) == 0 || to[0] != '/' {
		return false
	}
	if len(to) > 1 && (to[1] == '/' || to[1] == '\\') {
		return false
	}
	if strings.ContainsFunc(to, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return false
	}

	u, err := url.Parse(to)

	return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil
}
