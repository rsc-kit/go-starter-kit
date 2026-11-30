package auth

import (
	"sync"
	"time"
)

// RateLimiter allows MaxAttempts per key within Window.
type RateLimiter struct {
	MaxAttempts int
	Window      time.Duration
	// Store keeps the counts; nil is an in-memory store, which is one
	// process's - give every instance the same store when there are several.
	Store RateLimitStore
}

// RateLimitResult is what Attempt decided.
type RateLimitResult struct {
	Allowed   bool
	Remaining int
	ResetAt   time.Time
}

// RateLimitStore counts attempts per key.
type RateLimitStore interface {
	// Increment adds one to key's count, starting a window of length
	// window if none is open, and returns the count and when it resets.
	Increment(key string, window time.Duration) (count int, resetAt time.Time)
	Reset(key string)
}

var defaultStore = NewMemoryRateLimitStore()

// Attempt counts one attempt for key.
func (l RateLimiter) Attempt(key string) RateLimitResult {
	count, reset := l.store().Increment(key, l.Window)

	return RateLimitResult{Allowed: count <= l.MaxAttempts, Remaining: max(l.MaxAttempts-count, 0), ResetAt: reset}
}

// Reset forgets key's attempts - after a login that succeeded.
func (l RateLimiter) Reset(key string) {
	l.store().Reset(key)
}

func (l RateLimiter) store() RateLimitStore {
	if l.Store != nil {
		return l.Store
	}

	return defaultStore
}

// MemoryRateLimitStore is a RateLimitStore in this process's memory.
type MemoryRateLimitStore struct {
	mu      sync.Mutex
	windows map[string]*rateWindow
	// pruneAt is how many windows the map holds before the expired ones are
	// looked for again.
	pruneAt int
}

type rateWindow struct {
	count int
	reset time.Time
}

// pruneFloor is how many windows a store holds before it looks for any that
// expired.
const pruneFloor = 10000

// NewMemoryRateLimitStore is an empty store.
func NewMemoryRateLimitStore() *MemoryRateLimitStore {
	return &MemoryRateLimitStore{windows: map[string]*rateWindow{}, pruneAt: pruneFloor}
}

func (m *MemoryRateLimitStore) Increment(key string, window time.Duration) (int, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()

	// Expired windows go as others are counted, so the map does not grow
	// with every address that ever tried. Not on every count once it is
	// large: the scan holds the lock every limiter waits on, and a flood of
	// made-up keys had each attempt walk all of them. The next scan waits
	// until the map has doubled past what this one left.
	if len(m.windows) >= max(m.pruneAt, pruneFloor) {
		for k, w := range m.windows {
			if now.After(w.reset) {
				delete(m.windows, k)
			}
		}
		m.pruneAt = max(pruneFloor, 2*len(m.windows))
	}

	w, ok := m.windows[key]
	if !ok || now.After(w.reset) {
		w = &rateWindow{reset: now.Add(window)}
		m.windows[key] = w
	}
	w.count++

	return w.count, w.reset
}

func (m *MemoryRateLimitStore) Reset(key string) {
	m.mu.Lock()
	delete(m.windows, key)
	m.mu.Unlock()
}
