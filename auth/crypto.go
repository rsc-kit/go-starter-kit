package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// GenerateToken is n random bytes, hex-encoded.
func GenerateToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return hex.EncodeToString(b)
}

// SignData is data's HMAC-SHA256 under secret, hex-encoded.
func SignData(data string, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(data))

	return hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature reports whether signature is data's under secret.
func VerifySignature(data, signature string, secret []byte) bool {
	return TimingSafeEqual(SignData(data, secret), signature)
}

// TimingSafeEqual compares a and b in time that does not depend on where they
// differ.
func TimingSafeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Encrypt seals plain with AES-256-GCM under a 32-byte key.
func Encrypt(plain string, key []byte) (string, error) {
	gcm, err := sealer(key)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)

	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil)), nil
}

// Decrypt opens what Encrypt sealed under the same key.
func Decrypt(sealed string, key []byte) (string, error) {
	gcm, err := sealer(key)
	if err != nil {
		return "", err
	}

	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(raw) < gcm.NonceSize() {
		return "", errors.New("auth: not something Encrypt sealed")
	}

	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", errors.New("auth: sealed under another key, or altered")
	}

	return string(plain), nil
}

func sealer(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("auth: a key is 32 bytes")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}
