package rsc

import (
	"context"

	"github.com/dustin/go-humanize"
	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
)

// SecuritySettings is what the security settings page shows.
type SecuritySettings struct {
	CanManageTwoFactor   bool           `json:"canManageTwoFactor"`
	CanManagePasskeys    bool           `json:"canManagePasskeys"`
	Passkeys             []PasskeyShown `json:"passkeys"`
	TwoFactorEnabled     bool           `json:"twoFactorEnabled"`
	RequiresConfirmation bool           `json:"requiresConfirmation"`
}

// PasskeyShown is one row of the passkeys list.
type PasskeyShown struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	Authenticator  *string `json:"authenticator"`
	CreatedAtDiff  string  `json:"created_at_diff"`
	LastUsedAtDiff *string `json:"last_used_at_diff"`
}

func security(reg *rsckit.Registry) {
	reg.Handle("Security.settings", func(ctx context.Context) (*SecuritySettings, error) {
		_, u, err := signedIn(ctx)
		if err != nil {
			return nil, err
		}

		passkeys, err := app.PasskeysOf(ctx, u.ID)
		if err != nil {
			return nil, err
		}

		shown := make([]PasskeyShown, len(passkeys))
		for i, p := range passkeys {
			shown[i] = PasskeyShown{ID: p.ID, Name: p.Name, Authenticator: p.Authenticator(), CreatedAtDiff: humanize.Time(p.CreatedAt)}
			if p.LastUsedAt != nil {
				diff := humanize.Time(*p.LastUsedAt)
				shown[i].LastUsedAtDiff = &diff
			}
		}

		return &SecuritySettings{
			CanManageTwoFactor:   true,
			CanManagePasskeys:    true,
			Passkeys:             shown,
			TwoFactorEnabled:     u.TwoFactorEnabled,
			RequiresConfirmation: true,
		}, nil
	})
}
