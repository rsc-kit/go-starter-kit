// Package session keeps a visitor's session: a cookie with an opaque token,
// and the data behind it in the database.
//
// A page reaches it two ways. In a host call - a page's rpc() or a form's
// action - the cookie arrives forwarded by the renderer and goes back through
// rsckit.SetCookie: FromCall. A browser route of Go's own - a passkey
// ceremony, a link from an email - is an ordinary request: FromRequest, under
// Manager.LoadAndSave.
package session

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/alexedwards/scs/v2"
	rsckit "github.com/rsc-kit/go"
)

// CookieName is the session cookie's.
const CookieName = "rsc_kit_session"

// Lifetime is how long a session lasts. Its cookie ends with the browser
// unless the visitor asked to be remembered. There is no idle timeout: a
// page's reads cannot set a cookie, so a visitor reading pages would look
// idle to one.
const Lifetime = 30 * 24 * time.Hour

// Manager is the kit's scs session manager.
var Manager *scs.SessionManager

// Configure keeps sessions in db, their cookies Secure when secure.
func Configure(db *sql.DB, secure bool) {
	m := scs.New()
	m.Store = &store{db: db}
	m.Lifetime = Lifetime
	m.Cookie.Name = CookieName
	m.Cookie.HttpOnly = true
	m.Cookie.SameSite = http.SameSiteLaxMode
	m.Cookie.Secure = secure
	// A session ends with the browser unless the visitor asked to be
	// remembered.
	m.Cookie.Persist = false
	Manager = m
}

// Session is one visitor's session, for one call or request.
type Session struct {
	ctx  context.Context
	call bool
}

// FromCall loads the session the host call's forwarded cookie names.
func FromCall(ctx context.Context) (*Session, error) {
	token := ""
	r := http.Request{Header: http.Header{"Cookie": rsckit.HeadersFrom(ctx).Values("Cookie")}}
	if c, err := r.Cookie(CookieName); err == nil {
		token = c.Value
	}

	loaded, err := Manager.Load(ctx, token)
	if err != nil {
		return nil, err
	}

	return &Session{ctx: loaded, call: true}, nil
}

// FromRequest is the session Manager.LoadAndSave loaded for r. It writes
// its own cookie.
func FromRequest(r *http.Request) *Session {
	return &Session{ctx: r.Context()}
}

// Context carries the session.
func (s *Session) Context() context.Context { return s.ctx }

func (s *Session) Get(key string) any           { return Manager.Get(s.ctx, key) }
func (s *Session) GetString(key string) string  { return Manager.GetString(s.ctx, key) }
func (s *Session) GetInt64(key string) int64    { return Manager.GetInt64(s.ctx, key) }
func (s *Session) GetTime(key string) time.Time { return Manager.GetTime(s.ctx, key) }
func (s *Session) GetBool(key string) bool      { return Manager.GetBool(s.ctx, key) }
func (s *Session) Put(key string, value any)    { Manager.Put(s.ctx, key, value) }
func (s *Session) Remove(key string)            { Manager.Remove(s.ctx, key) }
func (s *Session) PopString(key string) string  { return Manager.PopString(s.ctx, key) }
func (s *Session) Renew() error                 { return Manager.RenewToken(s.ctx) }
func (s *Session) Destroy() error               { return Manager.Destroy(s.ctx) }
func (s *Session) Remember(remember bool)       { Manager.RememberMe(s.ctx, remember) }
func (s *Session) Exists(key string) bool       { return Manager.Exists(s.ctx, key) }
func (s *Session) Status() scs.Status           { return Manager.Status(s.ctx) }
func (s *Session) Flash(status string)          { s.Put("status", status) }

// New reports a session nothing has been kept for yet: a visitor with no
// cookie, or one whose session is gone.
func (s *Session) New() bool { return Manager.Token(s.ctx) == "" }

// ExpireAt ends the session at a time sooner than Lifetime. Signing in
// renews it, and it lasts as any other from then.
func (s *Session) ExpireAt(at time.Time) { Manager.SetDeadline(s.ctx, at) }

// Save writes what changed and, in a host call, puts the cookie on the
// page's response. An action saves; a page's read uses Persist, since a
// read batched with others has no response of its own to put a cookie on.
//
// Neither writes during a prefetch: a page the visitor has not opened. The
// sign-in guard on a settings link, prefetched just after logout, remembered
// it as where they were going, and the next sign-in landed there.
func (s *Session) Save() error {
	if !s.call || rsckit.Prefetching(s.ctx) {
		return nil
	}

	switch Manager.Status(s.ctx) {
	case scs.Unmodified:
		return nil
	case scs.Destroyed:
		rsckit.SetCookie(s.ctx, s.cookie("", time.Unix(1, 0), -1))
		return nil
	}

	token, expiry, err := Manager.Commit(s.ctx)
	if err != nil {
		return err
	}

	if Manager.GetBool(s.ctx, "__rememberMe") {
		rsckit.SetCookie(s.ctx, s.cookie(token, expiry, int(time.Until(expiry).Seconds())))
	} else {
		rsckit.SetCookie(s.ctx, s.cookie(token, time.Time{}, 0))
	}

	return nil
}

// Persist writes what changed without a cookie - for a page's read, which
// cannot set one. A session the visitor has no cookie for is not written.
func (s *Session) Persist() error {
	if !s.call || rsckit.Prefetching(s.ctx) || Manager.Status(s.ctx) != scs.Modified || Manager.Token(s.ctx) == "" {
		return nil
	}

	_, _, err := Manager.Commit(s.ctx)

	return err
}

func (s *Session) cookie(value string, expires time.Time, maxAge int) *http.Cookie {
	c := Manager.Cookie

	return &http.Cookie{
		Name: c.Name, Value: value, Path: "/", HttpOnly: c.HttpOnly,
		Secure: c.Secure, SameSite: c.SameSite, Expires: expires, MaxAge: maxAge,
	}
}

// store keeps sessions in the sessions table.
type store struct{ db *sql.DB }

func (s *store) Find(token string) ([]byte, bool, error) {
	var data []byte
	err := s.db.QueryRow(`SELECT data FROM sessions WHERE token = ? AND expiry > ?`, token, time.Now().Unix()).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}

	return data, err == nil, err
}

func (s *store) Commit(token string, data []byte, expiry time.Time) error {
	_, err := s.db.Exec(`INSERT INTO sessions (token, data, expiry) VALUES (?, ?, ?)
		ON CONFLICT (token) DO UPDATE SET data = excluded.data, expiry = excluded.expiry`, token, data, expiry.Unix())

	return err
}

func (s *store) Delete(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token = ?`, token)

	return err
}

// Prune deletes expired sessions; main runs it hourly.
func Prune(db *sql.DB) error {
	_, err := db.Exec(`DELETE FROM sessions WHERE expiry <= ?`, time.Now().Unix())

	return err
}
