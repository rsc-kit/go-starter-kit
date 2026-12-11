package rsc

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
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

// The visitor a guard hands its action is that call's alone: two people
// saving their profiles at once each change their own, and a stranger who
// calls after them is still a stranger.
func TestAGuardsVisitorIsItsOwnCallsOnly(t *testing.T) {
	h := kit(t)
	ada, adaUser := signedUp(t, h, "10.0.0.1")
	grace, graceUser := signedUp(t, h, "10.0.0.2")

	var wg sync.WaitGroup
	for i := range 20 {
		for _, who := range []struct {
			v    *browser
			u    *app.User
			name string
		}{{ada, adaUser, "Ada"}, {grace, graceUser, "Grace"}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// A browser of its own per call: the cookie is read, never written.
				v := &browser{t: t, kit: h, ip: who.v.ip, cookie: who.v.cookie}
				name := fmt.Sprintf("%s %d", who.name, i)
				if a := v.action("Settings.Profile.update", "/settings/profile", map[string]string{"name": name, "email": who.u.Email}); a.Status != 200 {
					t.Errorf("%s: %+v", name, a)
				}
			}()
		}
	}
	wg.Wait()

	for _, who := range []struct {
		u    *app.User
		name string
	}{{adaUser, "Ada"}, {graceUser, "Grace"}} {
		u, err := app.FindUser(context.Background(), who.u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(u.Name, who.name+" ") {
			t.Errorf("%s's profile was saved as %q", who.name, u.Name)
		}
	}

	stranger := &browser{t: t, kit: h, ip: "10.0.0.3"}
	if a := stranger.action("Settings.Profile.update", "/settings/profile", map[string]string{"name": "Eve", "email": "eve@example.com"}); a.Status != 401 {
		t.Fatalf("a stranger after them: %+v", a)
	}
}
