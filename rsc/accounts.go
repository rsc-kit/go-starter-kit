package rsc

import (
	"context"
	"strings"
	"time"

	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
)

// RegisterForm is what the sign-up page posts.
type RegisterForm struct {
	Name                 string `json:"name" validate:"required,max=255"`
	Email                string `json:"email" validate:"required,email,max=255"`
	Password             string `json:"password" validate:"required,min=8"`
	PasswordConfirmation string `json:"password_confirmation"`
}

// EmailForm asks for a reset link.
type EmailForm struct {
	Email string `json:"email" validate:"required,email"`
}

// ResetForm is the page a reset link opens.
type ResetForm struct {
	Token                string `json:"token" validate:"required"`
	Email                string `json:"email" validate:"required,email"`
	Password             string `json:"password" validate:"required,min=8"`
	PasswordConfirmation string `json:"password_confirmation"`
}

// PasswordForm is a password asked for again.
type PasswordForm struct {
	Password string `json:"password" validate:"required"`
}

func registration(reg *rsckit.Registry) {
	reg.HandleAction("Registration.store", func(ctx context.Context, in RegisterForm) error {
		v, err := guest(ctx)
		if err != nil {
			return err
		}

		in.Email = strings.ToLower(strings.TrimSpace(in.Email))
		taken, err := app.EmailTaken(ctx, in.Email, 0)
		if err != nil {
			return err
		}

		more := map[string]string{}
		if taken {
			more["email"] = "The email has already been taken."
		}

		if err := check(in, confirmed("password", in.Password, in.PasswordConfirmation), more); err != nil {
			return err
		}

		u, err := app.CreateUser(ctx, strings.TrimSpace(in.Name), in.Email, in.Password)
		if err != nil {
			return err
		}

		if err := app.SendEmailVerification(u); err != nil {
			return err
		}

		return v.login(u, false)
	})
	browserChecks(reg, "Registration.store", RegisterForm{})
}

func passwords(reg *rsckit.Registry) {
	reg.HandleAction("Password.email", func(ctx context.Context, in EmailForm) error {
		v, err := guest(ctx)
		if err != nil {
			return err
		}

		if err := check(in); err != nil {
			return err
		}

		u, err := app.FindUserByEmail(ctx, in.Email)
		if err != nil {
			return err
		}
		if u == nil {
			return rsckit.InvalidField("email", "We can't find a user with that email address.")
		}

		if !app.ResetLinkInterval.Attempt("reset:" + u.Key()).Allowed {
			return rsckit.InvalidField("email", "Please wait before retrying.")
		}

		if err := app.SendPasswordResetLink(u); err != nil {
			return err
		}

		return v.back(ctx, "We have emailed your password reset link.")
	})

	reg.HandleAction("Password.reset", func(ctx context.Context, in ResetForm) error {
		v, err := guest(ctx)
		if err != nil {
			return err
		}

		if err := check(in, confirmed("password", in.Password, in.PasswordConfirmation)); err != nil {
			return err
		}

		u, err := app.UserForReset(ctx, in.Token, in.Email)
		if err != nil {
			return err
		}
		if u == nil {
			return rsckit.InvalidField("email", "This password reset token is invalid.")
		}

		if err := u.SetPassword(ctx, in.Password); err != nil {
			return err
		}

		v.session.Flash("Your password has been reset.")
		if err := v.session.Save(); err != nil {
			return err
		}

		return rsckit.Redirect("/login")
	})

	reg.HandleAction("Password.confirm", func(ctx context.Context, in PasswordForm) error {
		v, u, err := signedIn(ctx)
		if err != nil {
			return err
		}

		if err := check(in); err != nil {
			return err
		}

		// A session someone else is holding is not a place to guess from.
		if err := throttled(app.SensitiveLimit, "confirm:"+u.Key(), "password", "Too many attempts. Please try again in %d seconds."); err != nil {
			return err
		}

		if !u.CheckPassword(in.Password) {
			return rsckit.InvalidField("password", "The provided password was incorrect.")
		}

		v.session.Put("auth.password_confirmed_at", time.Now().Unix())
		to := v.intended("/dashboard")
		if err := v.session.Save(); err != nil {
			return err
		}

		return rsckit.Redirect(to)
	})
}

func verification(reg *rsckit.Registry) {
	reg.HandleAction("Verification.send", func(ctx context.Context) error {
		v, u, err := signedIn(ctx)
		if err != nil {
			return err
		}

		if u.EmailVerifiedAt != nil {
			return rsckit.Redirect("/dashboard")
		}

		if !app.SensitiveLimit.Attempt("verification:" + u.Key()).Allowed {
			return rsckit.Refuse(429, "Too many attempts. Please try again in a minute.")
		}

		if err := app.SendEmailVerification(u); err != nil {
			return err
		}

		return v.back(ctx, "verification-link-sent")
	})
}
