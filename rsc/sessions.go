package rsc

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
	"github.com/rsc-kit/go-starter-kit/auth"
)

// LoginForm is what the login page posts.
type LoginForm struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
	Remember string `json:"remember"`
}

// TwoFactorChallengeForm is the second step of signing in: a code from the
// app, or one of the recovery codes.
type TwoFactorChallengeForm struct {
	Code         string `json:"code"`
	RecoveryCode string `json:"recovery_code"`
}

func sessions(reg *rsckit.Registry) {
	reg.HandleAction("Session.store", func(ctx context.Context, in LoginForm) error {
		v, err := guest(ctx)
		if err != nil {
			return err
		}

		if err := check(in); err != nil {
			return err
		}

		key := strings.ToLower(in.Email) + "|" + rsckit.ClientIP(ctx)
		if err := throttled(app.LoginLimit, "login:"+key, "email", "Too many login attempts. Please try again in %d seconds."); err != nil {
			return err
		}

		u, err := app.FindUserByEmail(ctx, in.Email)
		if err != nil {
			return err
		}

		if u == nil || !u.CheckPassword(in.Password) {
			if u == nil {
				// As long as a wrong password takes: against a real hash.
				// An empty one is refused before any work is done, and the
				// answer came back a few hundred thousand times sooner
				// for an address with no account.
				app.Hash.Verify(in.Password, noAccountHash())
			}

			return rsckit.InvalidField("email", "These credentials do not match our records.")
		}

		app.LoginLimit.Reset("login:" + key)

		// Signed in once the code is given too.
		if u.TwoFactorEnabled {
			if err := v.session.Renew(); err != nil {
				return err
			}
			v.session.Put("login.id", u.Key())
			v.session.Put("login.remember", in.Remember != "")
			if err := v.session.Save(); err != nil {
				return err
			}

			return rsckit.Redirect("/two-factor-challenge")
		}

		return v.login(u, in.Remember != "")
	}, rsckit.Guarded(isGuest))

	reg.HandleAction("Session.destroy", func(ctx context.Context) error {
		v, err := begin(ctx)
		if err != nil {
			return err
		}

		if err := v.auth.Logout(); err != nil {
			return err
		}
		if err := v.session.Save(); err != nil {
			return err
		}

		return rsckit.Redirect("/")
	}, rsckit.Guarded(isSignedIn))

	reg.HandleAction("TwoFactorChallenge.store", func(ctx context.Context, in TwoFactorChallengeForm) error {
		v, err := guest(ctx)
		if err != nil {
			return err
		}

		id, _ := strconv.ParseInt(v.session.GetString("login.id"), 10, 64)
		u, err := app.FindUser(ctx, id)
		if err != nil {
			return err
		}
		if u == nil || !u.TwoFactorEnabled {
			return rsckit.Redirect("/login")
		}

		field := "code"
		if in.RecoveryCode != "" {
			field = "recovery_code"
		}

		if err := throttled(app.TwoFactorLimit, "two-factor:"+u.Key(), field, "Too many attempts. Please try again in %d seconds."); err != nil {
			return err
		}

		var ok bool
		if in.RecoveryCode != "" {
			ok, err = u.UseRecoveryCode(ctx, in.RecoveryCode)
		} else {
			ok, err = u.VerifyTwoFactorCode(ctx, in.Code)
		}
		if err != nil {
			return err
		}

		if !ok {
			if field == "recovery_code" {
				return rsckit.InvalidField(field, "The provided two factor recovery code was invalid.")
			}

			return rsckit.InvalidField(field, "The provided two factor authentication code was invalid.")
		}

		remember := v.session.GetBool("login.remember")
		v.session.Remove("login.id")
		v.session.Remove("login.remember")
		app.TwoFactorLimit.Reset("two-factor:" + u.Key())

		return v.login(u, remember)
	}, rsckit.Guarded(isGuest))
}

// guest is the visitor, or a redirect for someone already signed in - an
// action's own "guest" guard: a page's middleware.ts does not cover what a
// form posts.
func guest(ctx context.Context) (*visitor, error) {
	v, err := begin(ctx)
	if err != nil {
		return nil, err
	}

	if u, err := v.user(); err != nil || u != nil {
		if err != nil {
			return nil, err
		}

		return nil, rsckit.Redirect("/dashboard")
	}

	return v, nil
}

// throttled spends one of limiter's attempts under key, refusing under
// field once there are none.
func throttled(limiter auth.RateLimiter, key, field, message string) error {
	result := limiter.Attempt(key)
	if result.Allowed {
		return nil
	}

	return rsckit.InvalidField(field, fmt.Sprintf(message, max(1, int(time.Until(result.ResetAt).Seconds()+0.5))))
}

var (
	noAccount     string
	noAccountOnce sync.Once
)

// noAccountHash is a hash of nothing in particular at the kit's cost, made
// the first time an email has no account.
func noAccountHash() string {
	noAccountOnce.Do(func() { noAccount, _ = app.Hash.Make(auth.GenerateToken(16)) })

	return noAccount
}
