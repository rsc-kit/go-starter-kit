// Package app is the kit's own: its settings, its users and passkeys, and
// the emails auth sends.
package app

import (
	"cmp"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"strings"
)

var (
	// Name is APP_NAME: the authenticator app's label, and emails' subject.
	Name = "rsc-kit"
	// URL is APP_URL, where visitors reach the app - the renderer's address,
	// not this server's. Links in emails start with it, and passkeys are
	// bound to its host.
	URL = "http://localhost:3000"
	// Key is APP_KEY: what two-factor secrets are encrypted and links signed
	// with.
	Key []byte
	// Env is APP_ENV, as Laravel reads it: unset is production.
	Env = "production"
	// DB is the database every query here uses.
	DB *sql.DB
)

// Configure reads the environment and keeps db.
func Configure(db *sql.DB) error {
	DB = db
	Name = cmp.Or(os.Getenv("APP_NAME"), Name)
	URL = strings.TrimRight(cmp.Or(os.Getenv("APP_URL"), URL), "/")
	Env = cmp.Or(os.Getenv("APP_ENV"), "production")

	if _, err := url.Parse(URL); err != nil {
		return errors.New("APP_URL is not a url")
	}

	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(os.Getenv("APP_KEY"), "base64:"))
	if err != nil || len(key) != 32 {
		return errors.New("APP_KEY must be 32 random bytes, base64-encoded; `go run . -key` prints one for .env")
	}
	Key = key

	return nil
}

// NewKey is a value for APP_KEY.
func NewKey() string {
	// Thirty-two bytes of it: GenerateToken answers in hex, and its
	// thirty-two characters were a 128-bit key in a 256-bit slot.
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	return "base64:" + base64.StdEncoding.EncodeToString(key)
}

// Secure reports whether the app is served over https, which its cookies
// then require.
func Secure() bool {
	return strings.HasPrefix(URL, "https://")
}

// PasswordMin is the shortest password accepted: 12 in production, 8
// elsewhere - the Laravel kit's Password::defaults() length, without its
// complexity rules, which NIST 800-63B advises against.
func PasswordMin() int {
	if Env == "production" {
		return 12
	}

	return 8
}
