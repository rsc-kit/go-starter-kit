// Package mail sends the few emails auth needs. With MAIL_HOST unset it
// writes them to the log instead, so a link to verify an address or reset a
// password is in the terminal running `go run .`.
package mail

import (
	"cmp"
	"fmt"
	"log"
	"net/smtp"
	"os"
	"strings"
)

// Message is one plain-text email.
type Message struct {
	To      string
	Subject string
	Body    string
}

// Send delivers m through MAIL_HOST:MAIL_PORT, or logs it.
func Send(m Message) error {
	host := os.Getenv("MAIL_HOST")
	if host == "" {
		log.Printf("mail to %s: %s\n\n%s\n", m.To, m.Subject, m.Body)
		return nil
	}

	from := cmp.Or(os.Getenv("MAIL_FROM_ADDRESS"), "hello@example.com")
	addr := host + ":" + cmp.Or(os.Getenv("MAIL_PORT"), "587")

	var auth smtp.Auth
	if user := os.Getenv("MAIL_USERNAME"); user != "" {
		auth = smtp.PlainAuth("", user, os.Getenv("MAIL_PASSWORD"), host)
	}

	body := strings.Join([]string{
		"From: " + from,
		"To: " + m.To,
		"Subject: " + m.Subject,
		"Content-Type: text/plain; charset=utf-8",
		"",
		m.Body,
	}, "\r\n")

	if err := smtp.SendMail(addr, auth, from, []string{m.To}, []byte(body)); err != nil {
		return fmt.Errorf("mail to %s: %w", m.To, err)
	}

	return nil
}
