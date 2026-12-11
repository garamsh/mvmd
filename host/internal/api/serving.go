package api

import (
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/garamsh/mvmd/lib/atomicfile"
)

// Serving is the pair the host API presents to its clients. It starts as the pair of the
// configuration and is replaced live by Replace, which also stores the new pair so a restart serves it
// (naru ADR 0077), or, once Follow is called, by what its files hold when they change.
type Serving struct {
	stored  string
	mu      sync.Mutex
	pair    tls.Certificate
	file    string
	keyFile string
	// follow is set by Follow, and loaded the files' stamps when the pair was read from them.
	follow bool
	loaded [2]stamp
}

// stamp is what tells a file that was written again: the file itself, which a write by rename
// replaces, its modification time and its size.
type stamp struct{ fi os.FileInfo }

func (a stamp) same(b stamp) bool {
	return os.SameFile(a.fi, b.fi) && a.fi.ModTime().Equal(b.fi.ModTime()) && a.fi.Size() == b.fi.Size()
}

func stampOf(path string) (stamp, error) {
	fi, err := os.Stat(path)
	return stamp{fi}, err
}

// NewServing loads the pair in certFile and keyFile. stored is where Replace keeps a replacement:
// one file holding the certificate and the key, written 0600 in one rename, so a crash leaves the pair
// that was there or the new one.
func NewServing(certFile, keyFile, stored string) (*Serving, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &Serving{stored: stored, pair: pair, file: certFile, keyFile: keyFile}, nil
}

// NewPendingServing is a Serving that holds no pair yet: a handshake is refused until Replace gives
// it one, which stored keeps as NewServing's does. It is for a host that has no pair of its own
// before its admission, whose first pair is the certificate the signer issues it then (ADR 0092).
func NewPendingServing(stored string) *Serving {
	return &Serving{stored: stored}
}

// ErrNoPair is a handshake's refusal while a pending Serving holds no pair.
var ErrNoPair = errors.New("the host has no pair to serve until it is admitted")

// Follow has the pair follow its files: at each handshake after a change of either file, the pair
// is read from them again (ADR 0091 item 4). It is for a pair another process renews in place, the
// one the host's own signer issues it (naru ADR 0125), whose old serial the signer revokes as it
// writes the new one, with no init left to restart hostd on the change. Files that do not hold a
// pair, as between the signer's write of the key and of the certificate, leave the pair that was
// served, and are read again at the next handshake. Replace is not used with it.
func (s *Serving) Follow() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cert, err := stampOf(s.file)
	if err != nil {
		return err
	}
	key, err := stampOf(s.keyFile)
	if err != nil {
		return err
	}
	s.follow, s.loaded = true, [2]stamp{cert, key}
	return nil
}

// reread takes the pair from its files again when either changed since it was read. s.mu is held.
func (s *Serving) reread() {
	cert, cerr := stampOf(s.file)
	key, kerr := stampOf(s.keyFile)
	now := [2]stamp{cert, key}
	if cerr != nil || kerr != nil || (now[0].same(s.loaded[0]) && now[1].same(s.loaded[1])) {
		return
	}
	pair, err := tls.LoadX509KeyPair(s.file, s.keyFile)
	if err != nil {
		return
	}
	s.pair, s.loaded = pair, now
}

// File is the file whose certificate is being served: the stored file after a Replace.
func (s *Serving) File() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.file
}

// GetCertificate is the tls.Config's callback.
func (s *Serving) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.follow {
		s.reread()
	}
	if len(s.pair.Certificate) == 0 {
		return nil, ErrNoPair
	}
	pair := s.pair
	return &pair, nil
}

// Replace stores the PEM certificate and key and serves them from the next handshake on. A pair that
// does not match is refused with nothing changed.
func (s *Serving) Replace(certPEM, keyPEM []byte) error {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if s.stored == "" {
		return errors.New("no file to keep the serving pair in")
	}
	if err := os.MkdirAll(filepath.Dir(s.stored), 0o755); err != nil {
		return err
	}
	both := append(append([]byte{}, certPEM...), keyPEM...)
	if err := atomicfile.Write(s.stored, both, 0o600); err != nil {
		return err
	}
	s.mu.Lock()
	s.pair, s.file = pair, s.stored
	s.mu.Unlock()
	return nil
}
