package rsc

import (
	"testing"

	rsckit "github.com/rsc-kit/go"
)

// Every action is guarded, as the Laravel kit's are: a guest-only form
// (sign-in, registration, a reset link) is guarded by being for guests, and
// nothing here is callable by anyone whatever their session.
func TestEveryActionIsGuarded(t *testing.T) {
	reg := rsckit.NewRegistry()
	Register(reg)

	m := reg.Manifest()
	if len(m.Standings) != 19 {
		t.Fatalf("%d actions have a standing, want 19: %v", len(m.Standings), m.Standings)
	}
	for name, standing := range m.Standings {
		if standing != "guarded" {
			t.Errorf("%s is %s, want guarded", name, standing)
		}
	}
}

// A stranger is turned away from a signed-in action before its fields are
// read, and a signed-in visitor from a guest's form.
func TestAStrangerIsRefusedBeforeTheActionRuns(t *testing.T) {
	h := kit(t)
	stranger := &browser{t: t, kit: h, ip: "203.0.113.9"}

	if got := stranger.action("Settings.Password.update", "/settings/password", map[string]string{"password": "x"}); got.Status != 401 {
		t.Fatalf("a stranger updating a password got %d, want 401", got.Status)
	}

	member, _ := signedUp(t, h, "203.0.113.10")
	if got := member.action("Session.store", "/login", map[string]string{"email": "a@example.com", "password": "x"}); got.Redirect == "" {
		t.Fatalf("a signed-in visitor at the login form was not sent on: %+v", got)
	}
}
