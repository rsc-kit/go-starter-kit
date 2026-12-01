package rsc

import (
	"testing"

	"github.com/rsc-kit/go-starter-kit/app"
)

func TestAPasswordIsTwelveCharactersInProductionAndEightElsewhere(t *testing.T) {
	defer func(env string) { app.Env = env }(app.Env)

	form := func(p string) RegisterForm {
		return RegisterForm{Name: "Ada", Email: "ada@example.com", Password: p, PasswordConfirmation: p}
	}

	app.Env = "production"
	if err := check(form("elevenchars")); err == nil {
		t.Fatal("eleven characters were accepted in production")
	}
	if err := check(form("twelve chars")); err != nil {
		t.Fatalf("twelve characters were refused in production: %v", err)
	}

	app.Env = "local"
	if err := check(form("eight...")); err != nil {
		t.Fatalf("eight characters were refused locally: %v", err)
	}
	if err := check(form("seven..")); err == nil {
		t.Fatal("seven characters were accepted locally")
	}
}
