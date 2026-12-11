package machines

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// The registrations the API takes, as orch's listener takes them [MA-21]: 1 a second, burst 10,
// from one source, and 1 a second, burst 30, from every source together.
const (
	registrationRate                = 1
	sourceBurst, registrationsBurst = 10, 30
	maxBuckets                      = 4096
	allSources                      = ""
)

type bucket struct {
	tokens float64
	last   time.Time
}

// limiter is a token bucket per name, refilled at registrationRate a second.
type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

// allow takes a token of the name's bucket of burst tokens and reports whether there was one. At
// maxBuckets it drops the buckets that have refilled, and refuses a new name when none has.
func (l *limiter) allow(name string, burst float64, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]*bucket{}
	}
	b, ok := l.buckets[name]
	if !ok && len(l.buckets) >= maxBuckets {
		for n, b := range l.buckets {
			if b.tokens+now.Sub(b.last).Seconds()*registrationRate >= sourceBurst && n != allSources {
				delete(l.buckets, n)
			}
		}
		if len(l.buckets) >= maxBuckets {
			return false
		}
	}
	if !ok {
		b = &bucket{tokens: burst, last: now}
		l.buckets[name] = b
	}
	b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*registrationRate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// source is the name a request's remote address is limited by: the IPv4 address, or the /64 an
// IPv6 address is in.
func source(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if a = a.Unmap(); a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}
