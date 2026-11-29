package rsc

import (
	"context"

	rsckit "github.com/rsc-kit/go"
)

// The guards the pages' middleware.ts files name, as Laravel's: auth,
// guest, verified, unverified, password.confirm, two-factor.challenged.
func guards(reg *rsckit.Registry) {
	reg.Middleware("auth", func(ctx context.Context, _ string) error {
		v, err := begin(ctx)
		if err != nil {
			return err
		}

		if u, err := v.user(); u != nil || err != nil {
			return err
		}

		// Back here once they have signed in.
		v.session.Put("url.intended", here(ctx))
		if err := v.session.Save(); err != nil {
			return err
		}

		return rsckit.Redirect("/login")
	})

	reg.Middleware("guest", func(ctx context.Context, _ string) error {
		v, err := begin(ctx)
		if err != nil {
			return err
		}

		if u, err := v.user(); u == nil || err != nil {
			return err
		}

		return rsckit.Redirect("/dashboard")
	})

	reg.Middleware("verified", func(ctx context.Context, _ string) error {
		_, u, err := signedIn(ctx)
		if err != nil {
			return err
		}

		if u.EmailVerifiedAt == nil {
			return rsckit.Redirect("/email/verify")
		}

		return nil
	})

	reg.Middleware("unverified", func(ctx context.Context, _ string) error {
		_, u, err := signedIn(ctx)
		if err != nil {
			return err
		}

		if u.EmailVerifiedAt != nil {
			return rsckit.Redirect("/dashboard")
		}

		return nil
	})

	reg.Middleware("password.confirm", func(ctx context.Context, _ string) error {
		v, _, err := signedIn(ctx)
		if err != nil {
			return err
		}

		if v.passwordConfirmed() {
			return nil
		}

		return v.confirmPassword(ctx)
	})

	// Only for someone the login sent on with a code still to give.
	reg.Middleware("two-factor.challenged", func(ctx context.Context, _ string) error {
		v, err := begin(ctx)
		if err != nil {
			return err
		}

		if v.session.GetString("login.id") == "" {
			return rsckit.Redirect("/login")
		}

		return nil
	})
}
