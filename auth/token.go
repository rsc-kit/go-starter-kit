package auth

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"
)

// TokenVerifier makes signed tokens that carry a user id, for a link in an
// email: a password reset, an address to verify. Nothing is stored. A token
// says who it is for and when it was made, and verifies only under the same
// secret and purpose, within Expiry.
//
// A token cannot be withdrawn, so a flow that must be used once checks
// IssuedAt against what using it changes - a reset against when the password
// last changed.
type TokenVerifier struct {
	Secret  []byte
	Purpose string
	// Expiry is how long a token verifies; 0 is an hour.
	Expiry time.Duration
}

// Token is what a verified token carried.
type Token struct {
	UserID   string
	IssuedAt time.Time
}

// CreateToken is a token for userID.
func (v TokenVerifier) CreateToken(userID string) string {
	body := base64.RawURLEncoding.EncodeToString([]byte(userID)) + "." +
		strconv.FormatInt(time.Now().UnixMilli(), 10) + "." + GenerateToken(16)

	return body + "." + v.sign(body)
}

// VerifyToken is what token carried, if it is genuine and not expired.
func (v TokenVerifier) VerifyToken(token string) (Token, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 || v.Purpose == "" {
		return Token{}, false
	}

	body := strings.Join(parts[:3], ".")
	if !TimingSafeEqual(v.sign(body), parts[3]) {
		return Token{}, false
	}

	id, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Token{}, false
	}

	ms, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return Token{}, false
	}

	issued := time.UnixMilli(ms)
	expiry := v.Expiry
	if expiry == 0 {
		expiry = time.Hour
	}

	if time.Since(issued) > expiry || time.Until(issued) > time.Minute {
		return Token{}, false
	}

	return Token{UserID: string(id), IssuedAt: issued}, true
}

func (v TokenVerifier) sign(body string) string {
	return SignData(v.Purpose+"|"+body, v.Secret)
}
