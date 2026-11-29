package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP makes and checks the six-digit codes an authenticator app shows
// (RFC 6238: SHA-1, 30 seconds).
type TOTP struct {
	// Window is how many 30-second steps either side of now a code may be
	// from; 0 is 1.
	Window int
}

var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret is a new base32 secret of 160 bits.
func (TOTP) GenerateSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)

	return secretEncoding.EncodeToString(b)
}

// GenerateQRURI is the otpauth:// url an authenticator app scans.
func (TOTP) GenerateQRURI(secret, issuer, account string) string {
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}

	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + q.Encode()
}

// Verify checks token against secret. lastUsedCounter is the step of the last
// code accepted (-1 for none): a code at or before it is refused, so a code
// is never accepted twice. On success, keep the returned counter and pass it
// back next time.
func (t TOTP) Verify(token, secret string, lastUsedCounter int64) (valid bool, counter int64) {
	token = strings.ReplaceAll(token, " ", "")
	key, err := secretEncoding.DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil || len(token) != 6 {
		return false, lastUsedCounter
	}

	window := t.Window
	if window == 0 {
		window = 1
	}

	now := time.Now().Unix() / 30
	for step := now - int64(window); step <= now+int64(window); step++ {
		if step <= lastUsedCounter {
			continue
		}
		if hmac.Equal([]byte(code(key, step)), []byte(token)) {
			return true, step
		}
	}

	return false, lastUsedCounter
}

// Code is the code for secret at t - for a test, or a seeder.
func (TOTP) Code(secret string, t time.Time) string {
	key, _ := secretEncoding.DecodeString(strings.ToUpper(secret))

	return code(key, t.Unix()/30)
}

func code(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	return fmt.Sprintf("%06d", value%1_000_000)
}

// GenerateRecoveryCodes is n codes to sign in with when the app is gone, each
// two groups of ten letters and digits.
func GenerateRecoveryCodes(n int) []string {
	codes := make([]string, n)
	for i := range codes {
		codes[i] = randomString(10) + "-" + randomString(10)
	}

	return codes
}

// RecoveryCodeResult is what VerifyRecoveryCode decided: whether code was one
// of them, and the codes left - each is good once.
type RecoveryCodeResult struct {
	Valid     bool
	Remaining []string
}

// VerifyRecoveryCode checks code against codes, comparing each in constant
// time.
func VerifyRecoveryCode(code string, codes []string) RecoveryCodeResult {
	code = strings.TrimSpace(code)
	result := RecoveryCodeResult{Remaining: make([]string, 0, len(codes))}

	for _, c := range codes {
		if !result.Valid && TimingSafeEqual(c, code) {
			result.Valid = true
			continue
		}
		result.Remaining = append(result.Remaining, c)
	}

	return result
}

const alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func randomString(n int) string {
	out := make([]byte, 0, n)
	buf := make([]byte, n*2)

	for len(out) < n {
		_, _ = rand.Read(buf)
		for _, b := range buf {
			// 248 is the largest multiple of 62 a byte holds: drawing
			// only below it keeps every letter equally likely.
			if b < 248 && len(out) < n {
				out = append(out, alphanumeric[b%62])
			}
		}
	}

	return string(out)
}
