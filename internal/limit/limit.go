// Package limit slows down people who try something too often.
package limit

import (
	"maps"
	"sync"
	"time"
)

const maxKeys = 10000

// Limiter allows a number of tries for each key, and gives them back one by one.
type Limiter struct {
	burst int
	every time.Duration
	Now   func() time.Time // for tests

	mu   sync.Mutex
	full map[string]time.Time // when all tries are back
}

// New makes a limiter for burst tries at once, and one more every so often.
func New(burst int, every time.Duration) *Limiter {
	return &Limiter{burst: burst, every: every, Now: time.Now, full: map[string]time.Time{}}
}

// Take uses up a try. If there is none left, it returns how long to wait.
func (l *Limiter) Take(key string) (wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	if _, known := l.full[key]; !known && len(l.full) >= maxKeys {
		maps.DeleteFunc(l.full, func(_ string, at time.Time) bool { return !at.After(now) })
		if len(l.full) >= maxKeys {
			key = "" // all others share one
		}
	}
	at := l.full[key]
	if at.Before(now) {
		at = now
	}
	at = at.Add(l.every)
	if wait = at.Sub(now) - time.Duration(l.burst)*l.every; wait > 0 {
		return wait
	}
	l.full[key] = at
	return 0
}

// Give returns a try that should not count.
func (l *Limiter) Give(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if at, ok := l.full[key]; ok {
		l.full[key] = at.Add(-l.every)
	}
}
