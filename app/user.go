package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/rsc-kit/go-starter-kit/auth"
)

// User is someone with an account. What is tagged json is what a page sees.
type User struct {
	ID               int64      `json:"id"`
	Name             string     `json:"name"`
	Email            string     `json:"email"`
	EmailVerifiedAt  *time.Time `json:"email_verified_at"`
	TwoFactorEnabled bool       `json:"two_factor_enabled"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`

	password             string
	twoFactorSecret      string
	twoFactorCodes       string
	twoFactorConfirmedAt *time.Time
	twoFactorLastUsed    int64
}

// Hash is the kit's password hashing: bcrypt at cost 12.
var Hash = auth.Hash{}

const userColumns = `id, name, email, email_verified_at, password, two_factor_secret,
	two_factor_recovery_codes, two_factor_confirmed_at, two_factor_last_used, created_at, updated_at`

func scanUser(row *sql.Row) (*User, error) {
	var (
		u                         User
		verified, confirmed, used sql.NullInt64
		secret, codes             sql.NullString
		created, updated          int64
	)

	err := row.Scan(&u.ID, &u.Name, &u.Email, &verified, &u.password, &secret, &codes, &confirmed, &used, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	u.EmailVerifiedAt = unixPtr(verified)
	u.twoFactorConfirmedAt = unixPtr(confirmed)
	u.twoFactorSecret, u.twoFactorCodes = secret.String, codes.String
	u.twoFactorLastUsed = -1
	if used.Valid {
		u.twoFactorLastUsed = used.Int64
	}
	u.TwoFactorEnabled = u.twoFactorSecret != "" && u.twoFactorConfirmedAt != nil
	u.CreatedAt, u.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()

	return &u, nil
}

func unixPtr(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := time.Unix(n.Int64, 0).UTC()

	return &t
}

// FindUser is the user with id, nil if there is none.
func FindUser(ctx context.Context, id int64) (*User, error) {
	return scanUser(DB.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
}

// FindUserByEmail is the user with email, nil if there is none.
func FindUserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(DB.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE email = ? COLLATE NOCASE`, strings.TrimSpace(email)))
}

// EmailTaken reports whether another user has email.
func EmailTaken(ctx context.Context, email string, except int64) (bool, error) {
	var n int
	err := DB.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE email = ? COLLATE NOCASE AND id != ?`, email, except).Scan(&n)

	return n > 0, err
}

// CreateUser makes an account.
func CreateUser(ctx context.Context, name, email, password string) (*User, error) {
	hash, err := Hash.Make(password)
	if err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	res, err := DB.ExecContext(ctx, `INSERT INTO users (name, email, password, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		name, email, hash, now, now)
	if err != nil {
		return nil, err
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}

	return FindUser(ctx, id)
}

// Key is the user's id as a session keeps it.
func (u *User) Key() string {
	return strconv.FormatInt(u.ID, 10)
}

// CheckPassword reports whether password is the user's.
func (u *User) CheckPassword(password string) bool {
	return Hash.Verify(password, u.password)
}

// Fingerprint changes whenever the password does, so a reset link made
// before the password changed - by that same link, or any other way - no
// longer works.
func (u *User) Fingerprint() string {
	sum := sha256.Sum256([]byte(u.password))

	return hex.EncodeToString(sum[:8])
}

// SetPassword changes the user's password.
func (u *User) SetPassword(ctx context.Context, password string) error {
	hash, err := Hash.Make(password)
	if err != nil {
		return err
	}

	u.password = hash

	return u.exec(ctx, `UPDATE users SET password = ?, updated_at = ? WHERE id = ?`, hash, time.Now().Unix(), u.ID)
}

// UpdateProfile changes the user's name and email. A new email is not
// verified yet.
func (u *User) UpdateProfile(ctx context.Context, name, email string) error {
	if !strings.EqualFold(email, u.Email) {
		u.EmailVerifiedAt = nil
	}
	u.Name, u.Email = name, email

	return u.exec(ctx, `UPDATE users SET name = ?, email = ?, email_verified_at = ?, updated_at = ? WHERE id = ?`,
		name, email, unixOrNil(u.EmailVerifiedAt), time.Now().Unix(), u.ID)
}

// MarkEmailVerified records that the user owns their email.
func (u *User) MarkEmailVerified(ctx context.Context) error {
	now := time.Now().UTC()
	u.EmailVerifiedAt = &now

	return u.exec(ctx, `UPDATE users SET email_verified_at = ? WHERE id = ?`, now.Unix(), u.ID)
}

// Delete removes the account, and its passkeys with it.
func (u *User) Delete(ctx context.Context) error {
	return u.exec(ctx, `DELETE FROM users WHERE id = ?`, u.ID)
}

func (u *User) exec(ctx context.Context, query string, args ...any) error {
	_, err := DB.ExecContext(ctx, query, args...)

	return err
}

// changed runs an update and says whether it changed a row.
func (u *User) changed(ctx context.Context, query string, args ...any) (bool, error) {
	result, err := DB.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}

	rows, err := result.RowsAffected()

	return rows > 0, err
}

func unixOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}

	return t.Unix()
}

// The two-factor secret and recovery codes are kept encrypted with APP_KEY:
// a copy of the database is not a copy of everyone's second factor.

var totp = auth.TOTP{}

// EnableTwoFactor gives the user a new secret and recovery codes, not yet
// confirmed: until a code from the app is given, signing in asks for none.
func (u *User) EnableTwoFactor(ctx context.Context) error {
	// On already: asked again - a double submit, a replayed action - this
	// wrote a new secret and unconfirmed it, and the next sign-in asked for
	// no code. Turning it off is its own action.
	if u.TwoFactorEnabled {
		return nil
	}

	secret, err := auth.Encrypt(totp.GenerateSecret(), Key)
	if err != nil {
		return err
	}

	codes, err := encryptCodes(auth.GenerateRecoveryCodes(8))
	if err != nil {
		return err
	}

	u.twoFactorSecret, u.twoFactorCodes, u.twoFactorConfirmedAt, u.TwoFactorEnabled = secret, codes, nil, false

	return u.exec(ctx, `UPDATE users SET two_factor_secret = ?, two_factor_recovery_codes = ?, two_factor_confirmed_at = NULL, two_factor_last_used = NULL WHERE id = ?`,
		secret, codes, u.ID)
}

// HasTwoFactorSecret reports whether a secret was made, confirmed or not.
func (u *User) HasTwoFactorSecret() bool {
	return u.twoFactorSecret != ""
}

// TwoFactorSecret is the secret the authenticator app holds.
func (u *User) TwoFactorSecret() (string, error) {
	if u.twoFactorSecret == "" {
		return "", errors.New("two-factor authentication is not enabled")
	}

	return auth.Decrypt(u.twoFactorSecret, Key)
}

// TwoFactorURI is the otpauth:// url the QR code carries.
func (u *User) TwoFactorURI() (string, error) {
	secret, err := u.TwoFactorSecret()
	if err != nil {
		return "", err
	}

	return totp.GenerateQRURI(secret, Name, u.Email), nil
}

// VerifyTwoFactorCode checks a code from the app, refusing one already used.
func (u *User) VerifyTwoFactorCode(ctx context.Context, code string) (bool, error) {
	secret, err := u.TwoFactorSecret()
	if err != nil {
		return false, nil
	}

	ok, counter := totp.Verify(code, secret, u.twoFactorLastUsed)
	if !ok {
		return false, nil
	}

	// Only forward: of two requests with one code, the second finds the
	// counter already there and is refused.
	spent, err := u.changed(ctx, `UPDATE users SET two_factor_last_used = ? WHERE id = ? AND (two_factor_last_used IS NULL OR two_factor_last_used < ?)`, counter, u.ID, counter)
	if spent {
		u.twoFactorLastUsed = counter
	}

	return spent, err
}

// ConfirmTwoFactor turns two-factor authentication on, once the app showed
// a code that verifies.
func (u *User) ConfirmTwoFactor(ctx context.Context, code string) (bool, error) {
	if ok, err := u.VerifyTwoFactorCode(ctx, code); !ok || err != nil {
		return false, err
	}

	now := time.Now().UTC()
	u.twoFactorConfirmedAt, u.TwoFactorEnabled = &now, true

	return true, u.exec(ctx, `UPDATE users SET two_factor_confirmed_at = ? WHERE id = ?`, now.Unix(), u.ID)
}

// DisableTwoFactor removes the secret and the codes.
func (u *User) DisableTwoFactor(ctx context.Context) error {
	u.twoFactorSecret, u.twoFactorCodes, u.twoFactorConfirmedAt, u.TwoFactorEnabled = "", "", nil, false

	return u.exec(ctx, `UPDATE users SET two_factor_secret = NULL, two_factor_recovery_codes = NULL, two_factor_confirmed_at = NULL, two_factor_last_used = NULL WHERE id = ?`, u.ID)
}

// RecoveryCodes are the codes not used yet.
func (u *User) RecoveryCodes() ([]string, error) {
	if u.twoFactorCodes == "" {
		return []string{}, nil
	}

	plain, err := auth.Decrypt(u.twoFactorCodes, Key)
	if err != nil {
		return nil, err
	}

	var codes []string

	return codes, json.Unmarshal([]byte(plain), &codes)
}

// RegenerateRecoveryCodes replaces every code with a new one.
func (u *User) RegenerateRecoveryCodes(ctx context.Context) error {
	return u.saveCodes(ctx, auth.GenerateRecoveryCodes(8))
}

// UseRecoveryCode spends code, if it is one, and puts a new code in its
// place.
func (u *User) UseRecoveryCode(ctx context.Context, code string) (bool, error) {
	codes, err := u.RecoveryCodes()
	if err != nil {
		return false, err
	}

	result := auth.VerifyRecoveryCode(code, codes)
	if !result.Valid {
		return false, nil
	}

	sealed, err := encryptCodes(append(result.Remaining, auth.GenerateRecoveryCodes(1)...))
	if err != nil {
		return false, err
	}

	// Only over the codes that were read: two requests with one code both
	// found it unspent, and the second changes nothing and is refused.
	spent, err := u.changed(ctx, `UPDATE users SET two_factor_recovery_codes = ? WHERE id = ? AND two_factor_recovery_codes = ?`, sealed, u.ID, u.twoFactorCodes)
	if spent {
		u.twoFactorCodes = sealed
	}

	return spent, err
}

func (u *User) saveCodes(ctx context.Context, codes []string) error {
	sealed, err := encryptCodes(codes)
	if err != nil {
		return err
	}
	u.twoFactorCodes = sealed

	return u.exec(ctx, `UPDATE users SET two_factor_recovery_codes = ? WHERE id = ?`, sealed, u.ID)
}

func encryptCodes(codes []string) (string, error) {
	plain, _ := json.Marshal(codes)

	return auth.Encrypt(string(plain), Key)
}
