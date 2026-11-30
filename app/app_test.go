package app

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rsc-kit/go-starter-kit/auth"
	"github.com/rsc-kit/go-starter-kit/database"
)

func configured(t *testing.T) {
	t.Helper()

	db, err := database.Open(filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	t.Setenv("APP_KEY", NewKey())
	if err := Configure(db); err != nil {
		t.Fatal(err)
	}
	Hash = auth.Hash{Cost: 4}
}

func TestNewKeyIsThirtyTwoRandomBytes(t *testing.T) {
	key := NewKey()

	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(key, "base64:"))
	if err != nil || len(raw) != 32 {
		t.Fatalf("%q decodes to %d bytes, %v", key, len(raw), err)
	}
	if key == NewKey() {
		t.Fatal("two keys were the same")
	}

	// What -key prints is what Configure takes.
	configured(t)
	if len(Key) != 32 {
		t.Fatalf("APP_KEY kept as %d bytes", len(Key))
	}
}

func TestEnablingTwoFactorAgainLeavesAConfirmedOneAsItIs(t *testing.T) {
	configured(t)
	ctx := context.Background()

	u, err := CreateUser(ctx, "Ada", "ada@example.com", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}

	if err := u.EnableTwoFactor(ctx); err != nil {
		t.Fatal(err)
	}
	secret, err := u.TwoFactorSecret()
	if err != nil {
		t.Fatal(err)
	}

	// Not confirmed yet: asking again starts over, with a new secret.
	if err := u.EnableTwoFactor(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _ := u.TwoFactorSecret(); again == secret {
		t.Fatal("an unconfirmed secret was kept")
	}
	secret, _ = u.TwoFactorSecret()

	if ok, err := u.ConfirmTwoFactor(ctx, totp.Code(secret, time.Now())); !ok || err != nil {
		t.Fatalf("confirm: %v %v", ok, err)
	}

	// On: a double submit or a replayed action changes nothing, read fresh
	// as the next request would.
	u, _ = FindUser(ctx, u.ID)
	if err := u.EnableTwoFactor(ctx); err != nil {
		t.Fatal(err)
	}

	u, _ = FindUser(ctx, u.ID)
	if after, _ := u.TwoFactorSecret(); !u.TwoFactorEnabled || after != secret {
		t.Fatalf("enabled %v, secret kept %v", u.TwoFactorEnabled, after == secret)
	}
}
