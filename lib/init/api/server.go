// Package api serves the Node API: HTTPS with JSON over mutual TLS 1.3, with a role taken from
// the client certificate's Organization
// (docs/architecture/adr/0017-the-node-api-is-served-by-init-over-mutual-tls-from-its-own-authority-and-naructl-is-its-client.md).
package api

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/garamsh/naru/lib/identity"
	"github.com/garamsh/naru/lib/init/apply"
	"github.com/garamsh/naru/lib/init/config"
	"github.com/garamsh/naru/lib/init/service"
	"github.com/garamsh/naru/lib/init/store"
	"github.com/garamsh/naru/lib/init/timesync"
	"github.com/garamsh/naru/lib/init/upgrade"
)

// Engine is the configuration the Node holds and the means to change it.
type Engine interface {
	// Config returns the stored configuration and its revision.
	Config() (revision int, cfg config.NodeConfig)
	// Apply applies a change.
	Apply(apply.Request) (apply.Result, error)
}

// Services reports the state of the services init supervises.
type Services interface {
	Status() []service.Status
}

// Logs holds the lines the services wrote.
type Logs interface {
	// Lines returns the kept lines of source numbered after the given number, the number of
	// the last line kept, and a channel that closes when another line is kept.
	Lines(source string, after uint64) (lines []string, last uint64, changed <-chan struct{})
}

// Deps is what the API reads from the Node.
type Deps struct {
	Services Services
	Logs     Logs
	// Version is the naru version init reports.
	Version string
	// BootID returns the kernel's ID of this boot.
	BootID func() (string, error)
	// Uptime returns how long the Node has been up.
	Uptime func() time.Duration
	// Reboot asks init to stop the services and reboot the Node. It returns at once, and is
	// called after the reply that asked for the reboot has been sent.
	Reboot func()
	// Upgrades is the in-place upgrade; nil on a Node that has none.
	Upgrades Upgrades
	// Extensions is the store of system extension images.
	Extensions Extensions
	// SignerSocket is the unix socket of the signer that /v1/signer forwards to.
	SignerSocket string
	// RevocationFile is where the API keeps the last revocation list it verified, so that a reboot
	// within the max age needs no fetch first. Empty keeps none.
	RevocationFile string
	// SignerNodeDir is where the Node's signer writes the pair and the pool the API serves when
	// spec.api.signerPair is set (ADR 0125); empty is config.SignerNodeDir.
	SignerNodeDir string
	Log           *slog.Logger
}

// Upgrades is the Node's in-place A/B upgrade.
type Upgrades interface {
	// Install stages the bundle read from body, whose SHA-256 is expected to be sha256, in the
	// trial slot and arms the firmware to boot it once. It does not reboot.
	Install(body io.Reader, sha256 string) (upgrade.Staged, error)
	// Slot is "default" or "trial", the slot this boot came from.
	Slot() string
	// Last returns how the last upgrade ended, and false when none has.
	Last() (upgrade.Outcome, bool)
}

// Server is the Node API. It serves nothing until Start, and applies nothing until Attach.
type Server struct {
	deps Deps
	// signerProxy serves /v1/signer.
	signerProxy http.Handler

	tls atomic.Pointer[serving] // what each handshake uses; Reload replaces it
	// revocations is the list the handshakes check clients against, nil when none is checked.
	revocations atomic.Pointer[identity.RevocationList]
	// crlSource is where the list is read from, decided at Start from the Node's configuration.
	crlSource identity.CRLSource

	mu     sync.Mutex
	chosen store.Stored // what GET /v1/config reports until an engine is attached
	engine Engine
	// rebooting is set once a reboot is accepted; a request that changes the Node is refused after.
	rebooting atomic.Bool
	// timeStatus reports the clock; nil until UseTime.
	timeStatus func() timesync.Status
	srv        *http.Server
	addr       net.Addr
	done       chan struct{} // closed when the serving goroutine ends
}

// New returns a Server that reads the Node through deps.
func New(deps Deps) *Server {
	s := &Server{deps: deps}
	s.signerProxy = s.newSignerProxy()
	return s
}

// Start serves the Node API for the configuration chosen at boot, on its spec.api.listen, and
// returns once the listener is open. When the configuration has no spec.api it logs that the
// API is off and serves nothing. Until Attach, GET /v1/config reports chosen and POST /v1/config
// is refused with 500.
func (s *Server) Start(chosen store.Stored) error {
	a := chosen.Config.Spec.API
	if a == nil {
		s.deps.Log.Info("the Node API is off: the configuration has no spec.api")
		return nil
	}
	var err error
	if s.crlSource, err = revocationSource(chosen.Config.Spec, s.deps.SignerSocket); err != nil {
		return fmt.Errorf("Node API: %w", err)
	}
	rev, err := s.newRevocations(*a, nil)
	if err != nil {
		return fmt.Errorf("Node API: %w", err)
	}
	conf, err := s.serving(*a, rev)
	if err != nil {
		return fmt.Errorf("Node API: %w", err)
	}
	if rev == nil {
		s.deps.Log.Warn("the Node API has no spec.api.revocationPublicKey: client certificates are checked against the client CA only, not against the revocation list")
	}
	ln, err := net.Listen("tcp", a.ListenAddr())
	if err != nil {
		return fmt.Errorf("Node API: %w", err)
	}
	s.revocations.Store(rev)
	s.tls.Store(conf)

	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// A refused handshake is not logged: it would fill the kept console log for anyone who can reach the port.
		ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				return s.tls.Load().config()
			},
		},
	}
	done := make(chan struct{})
	s.mu.Lock()
	s.chosen, s.addr, s.srv, s.done = chosen, ln.Addr(), srv, done
	s.mu.Unlock()

	go func() {
		defer close(done)
		if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
			s.deps.Log.Error("Node API stopped serving", "err", err)
		}
	}()
	s.deps.Log.Info("the Node API is listening", "addr", ln.Addr().String())
	return nil
}

// Attach hands the Server the engine that holds the Node's configuration, once the boot has
// finished. From then on the Server reads and applies through it.
func (s *Server) Attach(e Engine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.engine = e
}

// Reload makes the next handshake use the serving pair and the client CA of a. A connection
// already open keeps what it was made with, and the listener stays open.
func (s *Server) Reload(a config.API) error {
	if s.tls.Load() == nil {
		return errors.New("Node API: not serving")
	}
	rev, err := s.newRevocations(a, s.revocations.Load())
	if err != nil {
		return fmt.Errorf("Node API: %w", err)
	}
	conf, err := s.serving(a, rev)
	if err != nil {
		return fmt.Errorf("Node API: %w", err)
	}
	s.revocations.Store(rev)
	s.tls.Store(conf)
	s.deps.Log.Info("the Node API reloaded its serving pair, client CA and revocation key")
	return nil
}

// Addr returns the address the listener is open on, and nil when none is.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Close stops the listener, drops the connections and waits for the serving goroutine.
func (s *Server) Close() error {
	s.mu.Lock()
	srv, done := s.srv, s.done
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	err := srv.Close()
	<-done
	return err
}

// serving is what a handshake uses: conf; with signer, the pair and the pool the Node's signer
// writes; with store, the re-signings hostd keeps, trusted beside conf's client CAs. Each is read
// as it stands at each handshake.
type serving struct {
	conf   *tls.Config
	signer *signerFiles
	store  *storeFile
}

// config returns the configuration of a handshake.
func (s *serving) config() (*tls.Config, error) {
	switch {
	case s.signer != nil:
		return s.signer.config(s.conf)
	case s.store != nil:
		return s.store.config(s.conf), nil
	}
	return s.conf, nil
}

// serving returns what the handshakes of a use.
func (s *Server) serving(a config.API, revocations *identity.RevocationList) (*serving, error) {
	if !a.SignerPair {
		conf, err := tlsConfig(a, revocations)
		if err != nil || a.ClientCAStore == "" {
			return &serving{conf: conf}, err
		}
		return &serving{conf: conf, store: &storeFile{path: a.ClientCAStore}}, nil
	}
	files := &signerFiles{dir: s.deps.SignerNodeDir, extra: []byte(a.ClientCA)}
	if files.dir == "" {
		files.dir = config.SignerNodeDir
	}
	if a.ClientCA != "" && !x509.NewCertPool().AppendCertsFromPEM(files.extra) {
		return nil, errors.New("clientCA holds no certificate")
	}
	return &serving{conf: baseConfig(revocations), signer: files}, nil
}

// errNoSignerPair refuses a handshake before the Node's signer has written the pair and the pool.
var errNoSignerPair = errors.New("the Node's signer has not written its pair and pool yet")

// signerFiles is the pair and the pool the Node's signer writes in dir (ADR 0125), read again
// whenever one changes, with extra, spec.api.clientCA, trusted beside the pool.
type signerFiles struct {
	dir   string
	extra []byte

	mu   sync.Mutex
	pair *identity.FilePair
	pool *identity.FilePool
}

// config is base with the signer's pair and pool, or errNoSignerPair while either cannot be read.
// Before the signer has written them, each handshake tries to read them again. Once the signer has
// removed its pair, which it does when a revocation ends its Node, the pair last read is dropped
// and every handshake is refused.
func (f *signerFiles) config(base *tls.Config) (*tls.Config, error) {
	cert := filepath.Join(f.dir, filepath.Base(config.SignerNodeCertFile))
	_, statErr := os.Stat(cert)
	f.mu.Lock()
	if errors.Is(statErr, os.ErrNotExist) {
		f.pair = nil
	}
	if f.pair == nil {
		f.pair, _ = identity.NewFilePair(cert, filepath.Join(f.dir, filepath.Base(config.SignerNodeKeyFile)))
	}
	if f.pool == nil {
		f.pool, _ = identity.NewFilePool(filepath.Join(f.dir, filepath.Base(config.SignerNodeClientCAFile)))
	}
	pair, pool := f.pair, f.pool
	f.mu.Unlock()
	if pair == nil || pool == nil {
		return nil, errNoSignerPair
	}
	conf := base.Clone()
	conf.GetCertificate = pair.GetCertificate
	conf.ClientCAs = pool.Current().Clone()
	conf.ClientCAs.AppendCertsFromPEM(f.extra)
	return conf, nil
}

// storeFile is the file of re-signings hostd keeps of its clients' authorities on a host enrolled
// with orch (ADR 0126), read again whenever it changes. Until hostd has stored one there is none,
// and the client CA alone is trusted.
type storeFile struct {
	path string

	mu   sync.Mutex
	pool *identity.FilePool
}

// config is base with the store's certificates trusted beside its client CAs.
func (f *storeFile) config(base *tls.Config) *tls.Config {
	f.mu.Lock()
	if f.pool == nil {
		f.pool, _ = identity.NewFilePool(f.path)
	}
	pool := f.pool
	f.mu.Unlock()
	if pool == nil {
		return base
	}
	conf := base.Clone()
	conf.ClientCAs = base.ClientCAs.Clone()
	for _, c := range pool.Certificates() {
		conf.ClientCAs.AddCert(c)
	}
	return conf
}

// baseConfig is what every handshake has: TLS 1.3 only, and a client certificate required and
// verified against the client CAs and, when revocations is not nil, checked against the signer's
// revocation list.
func baseConfig(revocations *identity.RevocationList) *tls.Config {
	conf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		NextProtos: []string{"http/1.1"},
	}
	if revocations != nil {
		conf.VerifyConnection = revocations.VerifyConnection
	}
	return conf
}

// tlsConfig returns the configuration of one handshake: baseConfig with the serving pair and the
// client CA of a.
func tlsConfig(a config.API, revocations *identity.RevocationList) (*tls.Config, error) {
	key := []byte(a.Key)
	if a.KeyFile != "" {
		b, err := os.ReadFile(a.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("spec.api.keyFile: %w", err)
		}
		key = b
	}
	pair, err := tls.X509KeyPair([]byte(a.Certificate), key)
	if err != nil {
		return nil, fmt.Errorf("serving pair: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(a.ClientCA)) {
		return nil, errors.New("clientCA holds no certificate")
	}
	conf := baseConfig(revocations)
	conf.Certificates, conf.ClientCAs = []tls.Certificate{pair}, pool
	return conf, nil
}
