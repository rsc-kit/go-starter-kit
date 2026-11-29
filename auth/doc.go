// Package auth is the starter kit's authentication, in ideal-auth's terms:
// sessions (New, Attempt, Login, Logout), Hash, TokenVerifier, RateLimiter,
// TOTP and recovery codes, and the crypto they stand on.
//
// It imports nothing from the rest of the kit - not rsc-kit, not the database.
// The kit supplies a Session to keep the signed-in id in and the functions
// that find a user; everything here works the same behind any of them.
package auth
