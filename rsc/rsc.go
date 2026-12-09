// Package rsc is what the pages reach: the functions a server component
// calls with rpc(), the actions a form submits to, and the guards a
// middleware.ts names. It is the Laravel kit's app/Rsc, name for name, so
// the same pages run against either.
package rsc

import (
	"context"
	"net/url"
	"time"

	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
	"github.com/rsc-kit/go-starter-kit/auth"
	"github.com/rsc-kit/go-starter-kit/session"
)

// Register adds everything here to reg.
func Register(reg *rsckit.Registry) {
	guards(reg)
	shared(reg)
	security(reg)
	sessions(reg)
	registration(reg)
	passwords(reg)
	verification(reg)
	twoFactor(reg)
	passkeys(reg)
	settings(reg)
}

// visitor is who is asking, over their session.
type visitor struct {
	session *session.Session
	auth    *auth.Instance[*app.User]
}

func begin(ctx context.Context) (*visitor, error) {
	s, err := session.FromCall(ctx)
	if err != nil {
		return nil, err
	}

	return &visitor{session: s, auth: app.Auth.For(s.Context(), s)}, nil
}

// user is who is signed in, nil for a guest.
func (v *visitor) user() (*app.User, error) {
	u, ok, err := v.auth.User()
	if !ok || !app.Current(v.session, u) {
		return nil, err
	}

	return u, err
}

// signedIn is the visitor and their user, or the refusal a guest gets.
func signedIn(ctx context.Context) (*visitor, *app.User, error) {
	v, err := begin(ctx)
	if err != nil {
		return nil, nil, err
	}

	u, err := v.user()
	if err != nil {
		return nil, nil, err
	}
	if u == nil {
		return nil, nil, rsckit.Unauthenticated()
	}

	return v, u, nil
}

// The standings the actions are registered with, as the Laravel kit's
// #[Middleware] attributes: each runs before the action's fields are bound,
// and its refusal is the action's answer. The action reads the visitor again
// for its user; the guard is what makes a stranger's call stop here.
var (
	isGuest = func(ctx context.Context) error {
		_, err := guest(ctx)

		return err
	}
	isSignedIn = func(ctx context.Context) error {
		_, _, err := signedIn(ctx)

		return err
	}
	isVerified = func(ctx context.Context) error {
		_, _, err := verifiedUser(ctx)

		return err
	}
	hasConfirmedPassword = func(ctx context.Context) error {
		_, _, err := confirmedUser(ctx)

		return err
	}
)

// passwordTimeout is how long a confirmed password lets the visitor into
// settings that ask for it again: three hours, as Laravel's.
const passwordTimeout = 3 * time.Hour

func (v *visitor) passwordConfirmed() bool {
	at := v.session.GetInt64("auth.password_confirmed_at")

	return at > 0 && time.Since(time.Unix(at, 0)) < passwordTimeout
}

// confirmPassword sends the visitor to confirm their password, and back to
// where they were after.
func (v *visitor) confirmPassword(ctx context.Context) error {
	v.session.Put("url.intended", here(ctx))
	if err := v.session.Save(); err != nil {
		return err
	}

	return rsckit.Redirect("/user/confirm-password")
}

// intended is where the visitor was going before they were sent to sign in
// or confirm, or fallback when that is not a path on this site.
func (v *visitor) intended(fallback string) string {
	return app.Intended(v.session, fallback)
}

// here is the page the call was made from, as a path - where an action that
// answers "back" sends the visitor.
func here(ctx context.Context) string {
	page, ok := rsckit.PageFrom(ctx)
	if !ok {
		return "/"
	}

	u, err := url.Parse(page.URL)
	if err != nil || u.Path == "" || !app.LocalPath(u.RequestURI()) {
		return "/"
	}

	return u.RequestURI()
}

// login signs u in and sends them on.
func (v *visitor) login(u *app.User, remember bool) error {
	if err := v.auth.Login(u, auth.LoginOptions{Remember: remember}); err != nil {
		return err
	}
	app.Stamp(v.session, u)

	// Signing in is not confirming the password: password.confirm asks
	// again, as Laravel's does.
	to := v.intended("/dashboard")

	if err := v.session.Save(); err != nil {
		return err
	}

	return rsckit.Redirect(to)
}

// back flashes status and sends the visitor back to the page they were on.
func (v *visitor) back(ctx context.Context, status string) error {
	v.session.Flash(status)
	if err := v.session.Save(); err != nil {
		return err
	}

	return rsckit.Redirect(here(ctx))
}
