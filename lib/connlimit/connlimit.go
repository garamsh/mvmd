// Package connlimit bounds the connections a server holds in all and from each client address, so
// one client cannot take every slot.
package connlimit

import (
	"net/netip"
	"sync"
)

// Limiter counts the connections held in all and from each client address. Its methods are safe for
// concurrent use.
type Limiter struct {
	mu               sync.Mutex
	total, perSource int
	n                int
	by               map[netip.Addr]int
}

// New returns a Limiter that holds at most total connections, and at most perSource from one address.
func New(total, perSource int) *Limiter {
	return &Limiter{total: total, perSource: perSource, by: map[netip.Addr]int{}}
}

// Acquire takes a slot for src, or reports false when the Limiter or src is at its limit.
func (l *Limiter) Acquire(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n >= l.total || l.by[src] >= l.perSource {
		return false
	}
	l.n++
	l.by[src]++
	return true
}

// Release gives back a slot Acquire took for src.
func (l *Limiter) Release(src netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n--
	if l.by[src]--; l.by[src] <= 0 {
		delete(l.by, src)
	}
}
