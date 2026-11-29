package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

// Passkey is a credential a user signs in with instead of a password.
type Passkey struct {
	ID         int64
	UserID     int64
	Name       string
	Credential webauthn.Credential
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// Authenticator names what holds the passkey, by the AAGUID it reported -
// nil for one this list does not know, or that reports none.
func (p Passkey) Authenticator() *string {
	id, err := uuid.FromBytes(p.Credential.Authenticator.AAGUID)
	if err != nil {
		return nil
	}

	if name, ok := authenticators[id.String()]; ok {
		return &name
	}

	return nil
}

var authenticators = map[string]string{
	"fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "iCloud Keychain",
	"dd4ec289-e01d-41c9-bb89-70fa845d4bf2": "iCloud Keychain (Managed)",
	"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": "Google Password Manager",
	"adce0002-35bc-c60a-648b-0b25f1f05503": "Chrome on Mac",
	"08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello",
	"9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello",
	"6028b017-b1d4-4c02-b4b3-afcdafc96bb2": "Windows Hello",
	"bada5566-a7aa-401f-bd96-45619a55120d": "1Password",
	"d548826e-79b4-db40-a3d8-11116f7e8349": "Bitwarden",
	"531126d6-e717-415c-9320-3d9aa6981239": "Dashlane",
	"b84e4048-15dc-4dd0-8640-f4f60813c8af": "NordPass",
	"53414d53-554e-4700-0000-000000000000": "Samsung Pass",
	"cb69481e-8ff7-4039-93ec-0a2729a154a8": "YubiKey 5",
	"ee882879-721c-4913-9775-3dfcce97072a": "YubiKey 5",
}

const passkeyColumns = `id, user_id, name, credential, created_at, last_used_at`

func scanPasskey(scan func(...any) error) (*Passkey, error) {
	var (
		p       Passkey
		cred    string
		created int64
		used    sql.NullInt64
	)

	if err := scan(&p.ID, &p.UserID, &p.Name, &cred, &created, &used); err != nil {
		return nil, err
	}

	if err := json.Unmarshal([]byte(cred), &p.Credential); err != nil {
		return nil, err
	}

	p.CreatedAt = time.Unix(created, 0).UTC()
	p.LastUsedAt = unixPtr(used)

	return &p, nil
}

// PasskeysOf are a user's passkeys, newest first.
func PasskeysOf(ctx context.Context, userID int64) ([]Passkey, error) {
	rows, err := DB.QueryContext(ctx, `SELECT `+passkeyColumns+` FROM passkeys WHERE user_id = ? ORDER BY created_at DESC, id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	passkeys := []Passkey{}
	for rows.Next() {
		p, err := scanPasskey(rows.Scan)
		if err != nil {
			return nil, err
		}
		passkeys = append(passkeys, *p)
	}

	return passkeys, rows.Err()
}

// FindPasskey is the passkey with a credential id, nil if none.
func FindPasskey(ctx context.Context, credentialID []byte) (*Passkey, error) {
	p, err := scanPasskey(DB.QueryRowContext(ctx, `SELECT `+passkeyColumns+` FROM passkeys WHERE credential_id = ?`, credentialID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}

	return p, err
}

// CreatePasskey keeps a credential a user just registered.
func CreatePasskey(ctx context.Context, userID int64, name string, credential *webauthn.Credential) error {
	raw, err := json.Marshal(credential)
	if err != nil {
		return err
	}

	_, err = DB.ExecContext(ctx, `INSERT INTO passkeys (user_id, name, credential_id, credential, created_at) VALUES (?, ?, ?, ?, ?)`,
		userID, name, credential.ID, string(raw), time.Now().Unix())

	return err
}

// Used records a sign-in with the passkey, and the counter its
// authenticator moved to.
func (p *Passkey) Used(ctx context.Context, credential *webauthn.Credential) error {
	p.Credential.Authenticator.SignCount = credential.Authenticator.SignCount
	p.Credential.Authenticator.CloneWarning = credential.Authenticator.CloneWarning
	p.Credential.Flags = credential.Flags

	raw, err := json.Marshal(p.Credential)
	if err != nil {
		return err
	}

	_, err = DB.ExecContext(ctx, `UPDATE passkeys SET credential = ?, last_used_at = ? WHERE id = ?`, string(raw), time.Now().Unix(), p.ID)

	return err
}

// DeletePasskey removes one of a user's passkeys; false when they have none
// with that id.
func DeletePasskey(ctx context.Context, userID, id int64) (bool, error) {
	res, err := DB.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return false, err
	}

	n, err := res.RowsAffected()

	return n > 0, err
}

// WebAuthnUser is a user as go-webauthn asks about them.
type WebAuthnUser struct {
	*User
	Passkeys []Passkey
}

// ForWebAuthn is u with their passkeys loaded.
func ForWebAuthn(ctx context.Context, u *User) (*WebAuthnUser, error) {
	passkeys, err := PasskeysOf(ctx, u.ID)

	return &WebAuthnUser{User: u, Passkeys: passkeys}, err
}

func (w *WebAuthnUser) WebAuthnID() []byte          { return []byte(strconv.FormatInt(w.ID, 10)) }
func (w *WebAuthnUser) WebAuthnName() string        { return w.Email }
func (w *WebAuthnUser) WebAuthnDisplayName() string { return w.Name }
func (w *WebAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	creds := make([]webauthn.Credential, len(w.Passkeys))
	for i, p := range w.Passkeys {
		creds[i] = p.Credential
	}

	return creds
}
