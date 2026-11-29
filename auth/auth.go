package auth

import (
	"context"
	"errors"
	"sync"
)

// Session is where the signed-in id is kept between requests - the kit's is
// a server-side session behind a cookie. Auth reads and writes only the keys
// it owns.
type Session interface {
	GetString(key string) string
	Put(key string, value any)
	Remove(key string)
	// Renew gives the session a new id, keeping its data: on every change of
	// who is signed in, so an id seen before sign-in is worth nothing after.
	Renew() error
	// Destroy ends the session and its data.
	Destroy() error
	// Remember keeps the session past the browser closing.
	Remember(bool)
}

// Config is what Auth needs from the app: how to find a user.
type Config[U any] struct {
	// ResolveUser finds the user an id names; ok is false when none does.
	ResolveUser func(ctx context.Context, id string) (user U, ok bool, err error)
	// ResolveUserByCredentials finds the user credentials name, without the
	// password - Attempt checks that.
	ResolveUserByCredentials func(ctx context.Context, credentials map[string]string) (user U, ok bool, err error)
	// ID is a user's id, as Session keeps it.
	ID func(U) string
	// PasswordHash is a user's hash, "" for an account with no password.
	PasswordHash func(U) string
	// Hash checks a password; the zero Hash is bcrypt at cost 12.
	Hash Hash
	// AttemptUser, if set, may refuse a user whose password matched - an
	// account that is suspended, or one with two factors still to give.
	AttemptUser func(ctx context.Context, user U) bool
}

// Auth signs users in and out of Sessions.
type Auth[U any] struct {
	config Config[U]

	once  sync.Once
	dummy string
}

// New is an Auth for config.
func New[U any](config Config[U]) *Auth[U] {
	if config.ResolveUser == nil || config.ID == nil {
		panic("auth: Config needs ResolveUser and ID")
	}

	return &Auth[U]{config: config}
}

const sessionKey = "auth.id"

// Instance is one visitor's Auth, over their Session.
type Instance[U any] struct {
	auth    *Auth[U]
	ctx     context.Context
	session Session

	resolved bool
	user     U
	found    bool
}

// For is the visitor's Auth, over their session.
func (a *Auth[U]) For(ctx context.Context, session Session) *Instance[U] {
	return &Instance[U]{auth: a, ctx: ctx, session: session}
}

// LoginOptions say how long a sign-in lasts.
type LoginOptions struct {
	Remember bool
}

// AttemptFailure is why an attempt failed. It is a fact, not a message: show
// a visitor the same words for all of them, or the form says which emails
// have accounts.
type AttemptFailure string

const (
	NoUser      AttemptFailure = "no_user"
	NoPassword  AttemptFailure = "no_password"
	BadPassword AttemptFailure = "bad_password"
	Rejected    AttemptFailure = "rejected"
)

// AttemptResult is what AttemptWithReason found.
type AttemptResult[U any] struct {
	OK      bool
	User    U
	Failure AttemptFailure
}

// Login signs user in.
func (i *Instance[U]) Login(user U, options ...LoginOptions) error {
	if err := i.session.Renew(); err != nil {
		return err
	}

	i.session.Put(sessionKey, i.auth.config.ID(user))
	i.session.Remember(len(options) > 0 && options[0].Remember)
	i.user, i.found, i.resolved = user, true, true

	return nil
}

// LoginByID signs in the user id names.
func (i *Instance[U]) LoginByID(id string, options ...LoginOptions) error {
	user, ok, err := i.auth.config.ResolveUser(i.ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("auth: no user has that id")
	}

	return i.Login(user, options...)
}

// Attempt signs in the user credentials name if credentials["password"] is
// theirs.
func (i *Instance[U]) Attempt(credentials map[string]string, options ...LoginOptions) (bool, error) {
	result, err := i.AttemptWithReason(credentials, options...)

	return result.OK, err
}

// AttemptWithReason is Attempt, saying why it failed.
func (i *Instance[U]) AttemptWithReason(credentials map[string]string, options ...LoginOptions) (AttemptResult[U], error) {
	c := i.auth.config
	if c.ResolveUserByCredentials == nil || c.PasswordHash == nil {
		return AttemptResult[U]{}, errors.New("auth: Attempt needs ResolveUserByCredentials and PasswordHash")
	}

	lookup := make(map[string]string, len(credentials))
	for k, v := range credentials {
		if k != "password" {
			lookup[k] = v
		}
	}

	user, ok, err := c.ResolveUserByCredentials(i.ctx, lookup)
	if err != nil {
		return AttemptResult[U]{}, err
	}
	if !ok {
		// The same work as a wrong password, so how long a failure takes
		// does not say whether the email has an account.
		c.Hash.Verify(credentials["password"], i.auth.dummyHash())
		return AttemptResult[U]{Failure: NoUser}, nil
	}

	hash := c.PasswordHash(user)
	if hash == "" {
		return AttemptResult[U]{User: user, Failure: NoPassword}, nil
	}
	if !c.Hash.Verify(credentials["password"], hash) {
		return AttemptResult[U]{User: user, Failure: BadPassword}, nil
	}
	if c.AttemptUser != nil && !c.AttemptUser(i.ctx, user) {
		return AttemptResult[U]{User: user, Failure: Rejected}, nil
	}

	return AttemptResult[U]{OK: true, User: user}, i.Login(user, options...)
}

// dummyHash is a hash of nothing in particular at the configured cost, made
// the first time an email has no account.
func (a *Auth[U]) dummyHash() string {
	a.once.Do(func() { a.dummy, _ = a.config.Hash.Make(GenerateToken(16)) })

	return a.dummy
}

// Logout signs the visitor out and ends their session.
func (i *Instance[U]) Logout() error {
	var zero U
	i.user, i.found, i.resolved = zero, false, true

	return i.session.Destroy()
}

// ID is the signed-in user's id, "" for a guest.
func (i *Instance[U]) ID() string {
	return i.session.GetString(sessionKey)
}

// Check reports whether someone is signed in, as a user that still exists.
func (i *Instance[U]) Check() (bool, error) {
	_, ok, err := i.User()

	return ok, err
}

// User is who is signed in. A session naming a user that is gone is a guest.
func (i *Instance[U]) User() (U, bool, error) {
	if i.resolved {
		return i.user, i.found, nil
	}

	var zero U
	id := i.ID()
	if id == "" {
		i.resolved = true
		return zero, false, nil
	}

	user, ok, err := i.auth.config.ResolveUser(i.ctx, id)
	if err != nil {
		return zero, false, err
	}

	i.user, i.found, i.resolved = user, ok, true

	return user, ok, nil
}
