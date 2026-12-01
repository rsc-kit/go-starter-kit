package rsc

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/go-playground/validator/v10"
	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
)

// validate checks a form's struct by its validate tags - the same tags
// CheckInBrowser hands the browser, so a form says the same thing before it
// is sent as after.
var validate = func() *validator.Validate {
	v := validator.New(validator.WithRequiredStructEnabled())
	v.RegisterTagNameFunc(jsonName)
	// min=8 beside it is what the browser checks; this is the server's
	// app.PasswordMin, read at check time: 12 in production.
	_ = v.RegisterValidation("password", func(fl validator.FieldLevel) bool {
		return utf8.RuneCountInString(fl.Field().String()) >= app.PasswordMin()
	})

	return v
}()

func jsonName(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	if name == "-" {
		return ""
	}

	return name
}

// check validates in, answering a refusal with each field's first message,
// in Laravel's words - the Laravel kit's forms and these say the same thing.
// more are refusals of your own, added under their fields.
func check(in any, more ...map[string]string) error {
	errs := map[string][]string{}

	var failed validator.ValidationErrors
	if err := validate.Struct(in); errors.As(err, &failed) {
		for _, f := range failed {
			if len(errs[f.Field()]) == 0 {
				errs[f.Field()] = []string{message(f.Field(), f.Tag(), f.Param(), f.Kind())}
			}
		}
	} else if err != nil {
		return err
	}

	for _, m := range more {
		for field, msg := range m {
			if msg != "" && len(errs[field]) == 0 {
				errs[field] = []string{msg}
			}
		}
	}

	if len(errs) == 0 {
		return nil
	}

	return rsckit.Invalid(errs)
}

func message(field, rule, param string, kind reflect.Kind) string {
	attr := strings.ReplaceAll(field, "_", " ")

	switch rule {
	case "required":
		return fmt.Sprintf("The %s field is required.", attr)
	case "email":
		return fmt.Sprintf("The %s field must be a valid email address.", attr)
	case "lowercase":
		return fmt.Sprintf("The %s field must be lowercase.", attr)
	case "password":
		return fmt.Sprintf("The %s field must be at least %d characters.", attr, app.PasswordMin())
	case "min":
		if kind == reflect.String {
			return fmt.Sprintf("The %s field must be at least %s characters.", attr, param)
		}
		return fmt.Sprintf("The %s field must be at least %s.", attr, param)
	case "max":
		if kind == reflect.String {
			return fmt.Sprintf("The %s field must not be greater than %s characters.", attr, param)
		}
		return fmt.Sprintf("The %s field must not be greater than %s.", attr, param)
	}

	return fmt.Sprintf("The %s field is invalid.", attr)
}

// confirmed is Laravel's rule: the confirmation must match, and the message
// goes under the field it confirms.
func confirmed(field, value, confirmation string) map[string]string {
	if value == confirmation {
		return nil
	}

	return map[string]string{field: fmt.Sprintf("The %s field confirmation does not match.", strings.ReplaceAll(field, "_", " "))}
}

// browserChecks has a form check fn's input in the browser too, saying what
// check would: the messages come from the same tags and words.
func browserChecks(reg *rsckit.Registry, name string, in any) {
	t := reflect.TypeOf(in)
	messages := rsckit.Messages{}

	for i := range t.NumField() {
		f := t.Field(i)
		field := jsonName(f)
		if field == "" {
			continue
		}

		keywords := map[string]string{}
		for _, rule := range strings.Split(f.Tag.Get("validate"), ",") {
			rule, param, _ := strings.Cut(rule, "=")
			keyword := map[string]string{"required": "required", "email": "format", "min": "minLength", "max": "maxLength"}[rule]
			if keyword != "" {
				keywords[keyword] = message(field, rule, param, f.Type.Kind())
			}
		}

		if len(keywords) > 0 {
			messages[field] = keywords
		}
	}

	reg.CheckInBrowser(name, messages)
}
