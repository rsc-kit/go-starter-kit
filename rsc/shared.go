package rsc

import (
	"fmt"

	"context"

	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
	"github.com/rsc-kit/go-starter-kit/session"
)

// AuthSettings is configuration, the same for every visitor.
type AuthSettings struct {
	CanResetPassword bool   `json:"canResetPassword"`
	CanRegister      bool   `json:"canRegister"`
	PasswordRules    string `json:"passwordRules"`
}

// passwordMin is the shortest password the kit takes - in the forms' tags
// and in the passwordrules attribute a password manager reads.
const passwordMin = 8

func shared(reg *rsckit.Registry) {
	reg.Handle("Shared.user", func(ctx context.Context) (*app.User, error) {
		v, err := begin(ctx)
		if err != nil {
			return nil, err
		}

		return v.user()
	})

	// Every account here verifies its email.
	reg.Handle("Shared.mustVerifyEmail", func() bool { return true })

	// What the last action left for the next page - "Your password has been
	// reset". Read once: the page after that does not show it again.
	reg.Handle("Shared.status", func(ctx context.Context) (*string, error) {
		s, err := session.FromCall(ctx)
		if err != nil {
			return nil, err
		}

		status := s.PopString("status")
		if status == "" {
			return nil, nil
		}

		return &status, s.Persist()
	})

	// Takes no ctx, so the build stores it.
	reg.Handle("Shared.auth", func() AuthSettings {
		return AuthSettings{CanResetPassword: true, CanRegister: true, PasswordRules: fmt.Sprintf("minlength: %d;", app.PasswordMin())}
	})
}
