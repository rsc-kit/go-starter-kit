package rsc

import (
	"context"

	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
)

// CodeForm is a code from the authenticator app.
type CodeForm struct {
	Code string `json:"code" validate:"required"`
}

// QRCode is the setup QR code, and the url it carries.
type QRCode struct {
	SVG string `json:"svg"`
	URL string `json:"url"`
}

// SecretKey is the setup key, for an app that cannot scan.
type SecretKey struct {
	SecretKey string `json:"secretKey"`
}

// confirmedUser is the signed-in user once their password was given in the
// last three hours - otherwise they are sent to give it, and back after.
func confirmedUser(ctx context.Context) (*visitor, *app.User, error) {
	v, u, err := signedIn(ctx)
	if err != nil {
		return nil, nil, err
	}

	if !v.passwordConfirmed() {
		return nil, nil, v.confirmPassword(ctx)
	}

	return v, u, nil
}

func twoFactor(reg *rsckit.Registry) {
	reg.HandleAction("TwoFactor.enable", func(ctx context.Context) error {
		_, u, err := confirmedUser(ctx)
		if err != nil {
			return err
		}

		if err := u.EnableTwoFactor(ctx); err != nil {
			return err
		}

		rsckit.Revalidate(ctx, "page")

		return nil
	}, rsckit.Guarded(hasConfirmedPassword))

	reg.HandleAction("TwoFactor.confirm", func(ctx context.Context, in CodeForm) error {
		_, u, err := confirmedUser(ctx)
		if err != nil {
			return err
		}

		if err := check(in); err != nil {
			return err
		}

		ok, err := u.ConfirmTwoFactor(ctx, in.Code)
		if err != nil {
			return err
		}
		if !ok {
			return rsckit.InvalidField("code", "The provided two factor authentication code was invalid.")
		}

		rsckit.Revalidate(ctx, "page")

		return nil
	}, rsckit.Guarded(hasConfirmedPassword))

	reg.HandleAction("TwoFactor.disable", func(ctx context.Context) error {
		_, u, err := confirmedUser(ctx)
		if err != nil {
			return err
		}

		if err := u.DisableTwoFactor(ctx); err != nil {
			return err
		}

		rsckit.Revalidate(ctx, "page")

		return nil
	}, rsckit.Guarded(hasConfirmedPassword))

	// Nothing before two-factor authentication is enabled.
	reg.HandleAction("TwoFactor.qrCode", func(ctx context.Context) (*QRCode, error) {
		_, u, err := confirmedUser(ctx)
		if err != nil || !u.HasTwoFactorSecret() {
			return nil, err
		}

		uri, err := u.TwoFactorURI()
		if err != nil {
			return nil, err
		}

		svg, err := app.QRCodeSVG(uri)

		return &QRCode{SVG: svg, URL: uri}, err
	}, rsckit.Guarded(hasConfirmedPassword))

	reg.HandleAction("TwoFactor.secretKey", func(ctx context.Context) (*SecretKey, error) {
		_, u, err := confirmedUser(ctx)
		if err != nil || !u.HasTwoFactorSecret() {
			return nil, err
		}

		secret, err := u.TwoFactorSecret()

		return &SecretKey{SecretKey: secret}, err
	}, rsckit.Guarded(hasConfirmedPassword))

	reg.HandleAction("TwoFactor.recoveryCodes", func(ctx context.Context) ([]string, error) {
		_, u, err := confirmedUser(ctx)
		if err != nil {
			return nil, err
		}

		return u.RecoveryCodes()
	}, rsckit.Guarded(hasConfirmedPassword))

	reg.HandleAction("TwoFactor.regenerateRecoveryCodes", func(ctx context.Context) error {
		_, u, err := confirmedUser(ctx)
		if err != nil || !u.HasTwoFactorSecret() {
			return err
		}

		return u.RegenerateRecoveryCodes(ctx)
	}, rsckit.Guarded(hasConfirmedPassword))
}

func passkeys(reg *rsckit.Registry) {
	reg.HandleAction("Passkeys.destroy", func(ctx context.Context, id int64) error {
		_, u, err := confirmedUser(ctx)
		if err != nil {
			return err
		}

		if !app.PasskeyLimit.Attempt("passkeys:" + u.Key()).Allowed {
			return rsckit.Refuse(429, "Too many attempts. Please try again in a minute.")
		}

		deleted, err := app.DeletePasskey(ctx, u.ID, id)
		if err != nil {
			return err
		}
		if !deleted {
			return rsckit.Refuse(404, "That passkey is not yours, or was already removed.")
		}

		rsckit.Revalidate(ctx, "page")

		return nil
	}, rsckit.Guarded(hasConfirmedPassword))
}
