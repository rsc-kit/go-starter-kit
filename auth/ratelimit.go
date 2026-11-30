package auth

import (
	"math"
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
	// Attempts is key's count in its open window, without adding to it.
	Attempts(key string) int
	Reset(key string)
}

var defaultStore = NewMemoryRateLimitStore()

// Attempt counts one attempt for key.
func (l RateLimiter) Attempt(key string) RateLimitResult {
	count, reset := l.store().Increment(key, l.Window)

	return RateLimitResult{Allowed: count <= l.MaxAttempts, Remaining: max(l.MaxAttempts-count, 0), ResetAt: reset}
}

// TooMany reports key at its limit already, counting nothing - for a limit
// that counts only the attempts that failed.
func (l RateLimiter) TooMany(key string) bool {
	return l.store().Attempts(key) >= l.MaxAttempts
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
//
// It holds at most capacity windows. A full store lets the expired ones go
// and, when every one it holds is still counting, refuses a key it has not
// seen rather than forget one it has: making one up is free, and a flood of
// them evicting the oldest erased the count of whoever was being limited.
// An attempt under a key that is refused counts as one too many.
type MemoryRateLimitStore struct {
	mu       sync.Mutex
	windows  map[string]*rateWindow
	capacity int
	// scanAfter is when a full store next looks for expired windows: none
	// can expire before the earliest reset the last scan saw, and the scan
	// holds the lock every limiter waits on, so it runs at most once a
	// second however many new keys arrive meanwhile.
	scanAfter time.Time
}

type rateWindow struct {
	count int
	reset time.Time
}

// rateLimitCapacity is how many windows a store holds: a few megabytes.
const rateLimitCapacity = 100_000

// NewMemoryRateLimitStore is an empty store.
func NewMemoryRateLimitStore() *MemoryRateLimitStore {
	return &MemoryRateLimitStore{windows: map[string]*rateWindow{}, capacity: rateLimitCapacity}
}

func (m *MemoryRateLimitStore) Increment(key string, window time.Duration) (int, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()

	if w, ok := m.windows[key]; ok {
		if now.After(w.reset) {
			*w = rateWindow{reset: now.Add(window)}
		}
		w.count++

		return w.count, w.reset
	}

	if len(m.windows) >= m.capacity {
		if !now.Before(m.scanAfter) {
			m.prune(now)
		}
		if len(m.windows) >= m.capacity {
			return math.MaxInt, m.scanAfter
		}
	}

	w := &rateWindow{count: 1, reset: now.Add(window)}
	m.windows[key] = w

	return w.count, w.reset
}

// prune lets the expired windows go, and puts the next scan at the earliest
// reset left - but no sooner than a second from now.
func (m *MemoryRateLimitStore) prune(now time.Time) {
	next := now.Add(time.Second)
	earliest := time.Time{}
	for k, w := range m.windows {
		if now.After(w.reset) {
			delete(m.windows, k)
		} else if earliest.IsZero() || w.reset.Before(earliest) {
			earliest = w.reset
		}
	}

	if earliest.After(next) {
		next = earliest
	}
	m.scanAfter = next
}

func (m *MemoryRateLimitStore) Attempts(key string) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	if w, ok := m.windows[key]; ok && !time.Now().After(w.reset) {
		return w.count
	}

	return 0
}

func (m *MemoryRateLimitStore) Reset(key string) {
	m.mu.Lock()
	delete(m.windows, key)
	m.mu.Unlock()
}
