package rsc

import (
	"context"
	"strings"

	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
)

// ProfileForm is the profile settings page's.
type ProfileForm struct {
	Name  string `json:"name" validate:"required,max=255"`
	Email string `json:"email" validate:"required,email,max=255"`
}

// PasswordUpdateForm changes the password from the security settings page.
type PasswordUpdateForm struct {
	CurrentPassword      string `json:"current_password" validate:"required"`
	Password             string `json:"password" validate:"required,min=8,password"`
	PasswordConfirmation string `json:"password_confirmation"`
}

func settings(reg *rsckit.Registry) {
	reg.HandleAction("Settings.Profile.update", func(ctx context.Context, in ProfileForm) (string, error) {
		_, u, err := signedIn(ctx)
		if err != nil {
			return "", err
		}

		in.Name, in.Email = strings.TrimSpace(in.Name), strings.ToLower(strings.TrimSpace(in.Email))
		taken, err := app.EmailTaken(ctx, in.Email, u.ID)
		if err != nil {
			return "", err
		}

		more := map[string]string{}
		if taken {
			more["email"] = "The email has already been taken."
		}

		if err := check(in, more); err != nil {
			return "", err
		}

		if err := u.UpdateProfile(ctx, in.Name, in.Email); err != nil {
			return "", err
		}

		// The sidebar's user menu shows the name, and the page whether the
		// new email is verified: the answer carries both re-rendered.
		rsckit.Revalidate(ctx, "user-menu", "page")

		return "Profile updated.", nil
	}, rsckit.Guarded(isSignedIn))
	browserChecks(reg, "Settings.Profile.update", ProfileForm{})

	reg.HandleAction("Settings.Profile.destroy", func(ctx context.Context, in PasswordForm) error {
		v, u, err := verifiedUser(ctx)
		if err != nil {
			return err
		}

		if err := check(in); err != nil {
			return err
		}

		if err := throttled(app.SensitiveLimit, "delete:"+u.Key(), "password", "Too many attempts. Please try again in %d seconds."); err != nil {
			return err
		}

		if !u.CheckPassword(in.Password) {
			return rsckit.InvalidField("password", "The password is incorrect.")
		}

		if err := v.auth.Logout(); err != nil {
			return err
		}
		if err := u.Delete(ctx); err != nil {
			return err
		}
		if err := v.session.Save(); err != nil {
			return err
		}

		return rsckit.Redirect("/")
	}, rsckit.Guarded(isVerified))

	reg.HandleAction("Settings.Password.update", func(ctx context.Context, in PasswordUpdateForm) (string, error) {
		v, u, err := verifiedUser(ctx)
		if err != nil {
			return "", err
		}

		if !app.SensitiveLimit.Attempt("password:" + u.Key()).Allowed {
			return "", rsckit.Refuse(429, "Too many attempts. Please try again in a minute.")
		}

		more := map[string]string{}
		if in.CurrentPassword != "" && !u.CheckPassword(in.CurrentPassword) {
			more["current_password"] = "The password is incorrect."
		}

		if err := check(in, more, confirmed("password", in.Password, in.PasswordConfirmation)); err != nil {
			return "", err
		}

		if err := u.SetPassword(ctx, in.Password); err != nil {
			return "", err
		}

		// This session stays; every other one of theirs is a guest's now.
		app.Stamp(v.session, u)
		if err := v.session.Save(); err != nil {
			return "", err
		}

		return "Password updated.", nil
	}, rsckit.Guarded(isVerified))
}

// verifiedUser is signedIn for an action that, like its page, wants a
// verified email.
func verifiedUser(ctx context.Context) (*visitor, *app.User, error) {
	v, u, err := signedIn(ctx)
	if err != nil {
		return nil, nil, err
	}

	if u.EmailVerifiedAt == nil {
		return nil, nil, rsckit.Redirect("/email/verify")
	}

	return v, u, nil
}
