package auth

import (
	"crypto/sha256"
	"encoding/base64"

	"golang.org/x/crypto/bcrypt"
)

// Hash makes and checks password hashes with bcrypt.
type Hash struct {
	// Cost is bcrypt's work factor; 0 is 12.
	Cost int
}

// Make hashes password.
func (h Hash) Make(password string) (string, error) {
	cost := h.Cost
	if cost == 0 {
		cost = 12
	}

	out, err := bcrypt.GenerateFromPassword(prehash(password), cost)

	return string(out), err
}

// Verify reports whether password is the one hash was made from. A hash that
// is not bcrypt's is a mismatch, not an error.
func (h Hash) Verify(password, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), prehash(password)) == nil
}

// prehash keeps a password past bcrypt's 72 bytes from being cut short:
// longer ones are hashed first, so every byte counts.
func prehash(password string) []byte {
	if len(password) <= 72 {
		return []byte(password)
	}

	sum := sha256.Sum256([]byte(password))

	return []byte(base64.StdEncoding.EncodeToString(sum[:]))
}
