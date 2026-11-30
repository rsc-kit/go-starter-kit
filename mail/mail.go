// Package mail sends the few emails auth needs. With MAIL_HOST unset it
// writes them to the log instead, so a link to verify an address or reset a
// password is in the terminal running `go run .`.
package mail

import (
	"cmp"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"os"
	"strings"
	"time"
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

	if err := deliver(addr, host, auth, from, m.To, []byte(body)); err != nil {
		return fmt.Errorf("mail to %s: %w", m.To, err)
	}

	return nil
}

// timeout is how long one message may take, connecting included. The form
// that asked for the mail is waiting on it, and smtp.SendMail waits on a
// server that stopped answering for as long as the server likes.
const timeout = 15 * time.Second

// deliver is smtp.SendMail with a deadline.
func deliver(addr, host string, auth smtp.Auth, from, to string, body []byte) error {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()

	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return err
		}
	}

	if auth != nil {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("the server does not take a username and password")
		}
		if err := c.Auth(auth); err != nil {
			return err
		}
	}

	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}

	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}

	return c.Quit()
}
