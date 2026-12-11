package proxy

import (
	"crypto/x509"
	"errors"
	"sync"
)

// errNoLongerAdmitted ends a caller-only request that a table loaded while it was under way no
// longer admits.
var errNoLongerAdmitted = errors.New("a table loaded since no longer admits the caller")

// underWay is a caller-only connection or request under way, which each table the proxy loads
// checks again (ADR 0094).
type underWay struct {
	// host is the name it was routed by.
	host string
	// peers is the chain the client presented, its own certificate first.
	peers  []*x509.Certificate
	remote string
	// end ends it; it is called once, with the lock of the set held, and does not block.
	end func()
}

// underWays is the set of caller-only connections and requests under way.
type underWays struct {
	mu  sync.Mutex
	set map[*underWay]struct{}
}

// join adds u to the set when t, the table in force as the set's lock is taken, admits it, and
// returns the func that takes it out. Taking the table under the lock is what leaves no gap: a
// table stored before join takes the lock is the one u is checked against, and one stored after
// is checked against u by recheck, which takes the same lock.
func (s *Server) join(u *underWay) (leave func(), err error) {
	s.underWay.mu.Lock()
	defer s.underWay.mu.Unlock()
	if err := s.conf.Routes.table().admits(u.host, u.peers); err != nil {
		return nil, err
	}
	s.underWay.set[u] = struct{}{}
	return func() {
		s.underWay.mu.Lock()
		delete(s.underWay.set, u)
		s.underWay.mu.Unlock()
	}, nil
}

// recheck ends each caller-only connection or request under way that t, a table just loaded,
// no longer admits.
func (s *Server) recheck(t *table) {
	s.underWay.mu.Lock()
	defer s.underWay.mu.Unlock()
	for u := range s.underWay.set {
		err := t.admits(u.host, u.peers)
		if err == nil {
			continue
		}
		delete(s.underWay.set, u)
		s.conf.Log.Info("ended a caller-only connection the table no longer admits", "revision", t.revision, "host", u.host, "remote", u.remote, "err", err)
		u.end()
	}
}
