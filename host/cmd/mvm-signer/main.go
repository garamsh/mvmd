// Command mvm-signer is the signer of naru's identities (docs/architecture/naru/signer.md): the one
// process that holds the authority keys. Its subcommands are init, serve, join-key, join and restore.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/garamsh/mvmd/host/internal/signer"
	"github.com/garamsh/mvmd/lib/atomicfile"
	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/metrics"
)

const defaultDir = "/var/lib/naru/signer"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mvm-signer init|serve|join-key|join|restore [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = runInit(log, os.Args[2:])
	case "serve":
		err = runServe(log, os.Args[2:])
	case "join-key":
		err = runJoinKey(log, os.Args[2:])
	case "join":
		err = runJoin(log, os.Args[2:])
	case "restore":
		err = runRestore(log, os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "mvm-signer: unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
	if err != nil {
		log.Error("mvm-signer failed", "command", os.Args[1], "err", err.Error())
		os.Exit(1)
	}
}

func open(log *slog.Logger, dir string) (*signer.Signer, error) {
	return signer.Open(signer.Options{Dir: dir, Log: log})
}

// nodeOptions is the signer's own Node from serve's flags: none without --node-id, and an error
// for an ID without names or a directory, or names or a directory without an ID.
func nodeOptions(id, names, dir string) (*signer.NodeOptions, error) {
	if id == "" {
		if names != "" || dir != "" {
			return nil, errors.New("--node-name and --node-dir need --node-id")
		}
		return nil, nil
	}
	if names == "" || dir == "" {
		return nil, errors.New("--node-id needs --node-name and --node-dir")
	}
	node := &signer.NodeOptions{ID: id, Names: strings.Split(names, ","), Dir: dir}
	for _, name := range append([]string{id}, node.Names...) {
		if !identity.IsNodeName(name) {
			return nil, fmt.Errorf("--node-id and --node-name take IP addresses and DNS names with no wildcard, got %q", name)
		}
	}
	return node, nil
}

func runInit(log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", defaultDir, "the signer's directory, mode 0700")
	recovery := fs.String("recovery-public", "", "file holding the recovery key's public half")
	csrFile := fs.String("root-csr", "", "file holding the certificate request of the first root identity, PEM or DER")
	out := fs.String("root-cert", "", "file the first root certificate is written to")
	revPub := fs.String("revocation-public-key", "", "file the revocation key's public half is written to, PKIX PEM, which orch reads")
	_ = fs.Parse(args)
	if *recovery == "" || *csrFile == "" || *out == "" || *revPub == "" {
		return errors.New("--recovery-public, --root-csr, --root-cert and --revocation-public-key are required")
	}
	pubData, err := os.ReadFile(*recovery)
	if err != nil {
		return err
	}
	pub, err := identity.ParseRecoveryPublic(pubData)
	if err != nil {
		return err
	}
	csr, err := readCSR(*csrFile)
	if err != nil {
		return err
	}
	s, err := open(log, *dir)
	if err != nil {
		return err
	}
	rootCert, err := initRoot(s, signer.InitOptions{RecoveryPublic: pub, RootCSR: csr})
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCert})
	// The file is PEM, as `mvmctl operator person --cert` and the operations documents read it.
	if err := atomicfile.Write(*out, certPEM, 0o644); err != nil {
		return err
	}
	auth, err := s.Authorities()
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(auth.RevocationKey))
	if err != nil {
		return err
	}
	revPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := atomicfile.Write(*revPub, revPEM, 0o644); err != nil {
		return err
	}
	// Init runs the first boot as a service whose output is on the console, which is where the
	// operator reads what spec.orch needs, and the host authority that the Node's APIs are reached
	// through (naru ADR 0126): none holds a secret.
	hostPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth.Host})
	fmt.Printf("root certificate:\n%s\nrevocation public key:\n%s\nhost authority:\n%s", certPEM, revPEM, hostPEM)
	return nil
}

// initRoot initialises the signer and returns the first root certificate. A signer that is
// initialised already, by an init a crash stopped before the certificate reached its file, gives
// the certificate it kept, so running init again completes the outputs.
func initRoot(s *signer.Signer, opts signer.InitOptions) ([]byte, error) {
	root, err := s.Init(opts)
	if errors.Is(err, signer.ErrInitialised) {
		if kept, kerr := s.RootCertificate(); kerr == nil {
			return kept, nil
		}
	}
	return root.Certificate, err
}

// readCSR reads a certificate request that is PEM or DER and returns its DER.
func readCSR(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE REQUEST" {
			return nil, fmt.Errorf("%s holds a PEM %q, not a CERTIFICATE REQUEST", path, block.Type)
		}
		return block.Bytes, nil
	}
	return data, nil
}

func runServe(log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := fs.String("dir", defaultDir, "the signer's directory, mode 0700")
	socket := fs.String("socket", "/run/mvm-signer/signer.sock", "unix socket of the API")
	mode := fs.String("socket-mode", "0660", "octal mode of the socket")
	peer := fs.String("peer-listen", "", "address of the peer listener other signers replicate from; empty serves none")
	names := fs.String("peer-name", "", "comma-separated DNS names or IPs of the peer listener's serving certificate")
	metricsAddr := fs.String("metrics-addr", "", "address that serves /metrics over plain HTTP; empty serves none")
	nodeID := fs.String("node-id", "", "the host ID of the signer's own Node, which the signer issues a host certificate; empty issues none")
	nodeNames := fs.String("node-name", "", "comma-separated DNS names or IPs of the Node's certificate, beside --node-id and 127.0.0.1")
	nodeDir := fs.String("node-dir", "", "directory the Node's certificate, its key and the pool of the APIs' clients are written to")
	_ = fs.Parse(args)
	m, err := strconv.ParseUint(*mode, 8, 32)
	if err != nil {
		return fmt.Errorf("--socket-mode: %w", err)
	}
	node, err := nodeOptions(*nodeID, *nodeNames, *nodeDir)
	if err != nil {
		return err
	}
	s, err := signer.Open(signer.Options{Dir: *dir, Log: log, Node: node})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// A blank signer serves its socket alone, which answers every call that it holds no
	// authorities: init, join and restore fill the directory before serve starts (naru ADR 0127), and the
	// peer listener signs its serving certificate with an authority a blank signer does not have.
	blank := !s.Initialised()
	if blank {
		log.Warn("the signer holds no authorities: only the socket is served, and it issues nothing")
		peer = new(string)
	}

	ln, err := signer.ListenSocket(*socket, os.FileMode(m), log)
	if err != nil {
		return err
	}
	reg := metrics.New()
	requests := promauto.With(reg).NewCounterVec(prometheus.CounterOpts{
		Name: "naru_signer_http_requests_total", Help: "Requests the signer served, by listener, method and status code.",
	}, []string{"listener", "method", "code"})
	count := func(listener string, h http.Handler) http.Handler {
		return promhttp.InstrumentHandlerCounter(requests.MustCurryWith(prometheus.Labels{"listener": listener}), h)
	}
	if !blank {
		go s.KeepAuthorities(ctx)
	}
	if *metricsAddr != "" {
		go func() {
			if err := metrics.Serve(ctx, *metricsAddr, reg); err != nil {
				log.Error("the metrics listener stopped", "addr", *metricsAddr, "err", err.Error())
			}
		}()
	}
	servers := []*http.Server{{Handler: count("socket", s.Handler()), ReadHeaderTimeout: 10 * time.Second}}
	listeners := []net.Listener{ln}
	if *peer != "" {
		conf, err := s.PeerTLSConfig(strings.Split(*names, ","))
		if err != nil {
			return err
		}
		pl, err := net.Listen("tcp", *peer)
		if err != nil {
			return err
		}
		servers = append(servers, &http.Server{Handler: count("peer", s.PeerHandler()), TLSConfig: conf, ReadHeaderTimeout: 10 * time.Second})
		listeners = append(listeners, pl)
	}
	errc := make(chan error, len(servers))
	for i := range servers {
		go func() {
			if servers[i].TLSConfig != nil {
				errc <- servers[i].ServeTLS(listeners[i], "", "")
				return
			}
			errc <- servers[i].Serve(listeners[i])
		}()
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdown)
	}
	return nil
}

func runJoinKey(log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("join-key", flag.ExitOnError)
	dir := fs.String("dir", defaultDir, "the signer's directory, mode 0700")
	out := fs.String("out", "", "file the join key's public half is written to")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("--out is required")
	}
	s, err := open(log, *dir)
	if err != nil {
		return err
	}
	pub, err := s.NewJoinKey()
	if err != nil {
		return err
	}
	if err := atomicfile.Write(*out, pub, 0o644); err != nil {
		return err
	}
	// Init runs this as a setup whose output is on the console, which is where the operator reads
	// the public key to have root authorise it; mvmctl signer authorise-replica reads the raw bytes.
	fmt.Printf("join key (base64, the raw 32 bytes of the public key):\n%s\n", base64.StdEncoding.EncodeToString(pub))
	return nil
}

func runJoin(log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	dir := fs.String("dir", defaultDir, "the signer's directory, mode 0700")
	hostID := fs.String("host-id", "", "the host ID root authorised")
	peer := fs.String("peer", "", "https URL of the existing signer's peer listener")
	peerCA := fs.String("peer-ca", "", "file holding the PEM of the orch authority the peer's certificate chains to")
	authz := fs.String("authorisation", "", "file holding root's signed replicate request")
	_ = fs.Parse(args)
	if *hostID == "" || *peer == "" || *peerCA == "" || *authz == "" {
		return errors.New("--host-id, --peer, --peer-ca and --authorisation are required")
	}
	ca, err := os.ReadFile(*peerCA)
	if err != nil {
		return err
	}
	req, err := os.ReadFile(*authz)
	if err != nil {
		return err
	}
	s, err := open(log, *dir)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return s.Join(ctx, signer.JoinOptions{HostID: *hostID, PeerURL: *peer, PeerCA: ca, Authorisation: req})
}

// runRestore fills a blank directory from a sealed bundle at the signer's start, as init runs it
// from spec.signer.restore (naru ADR 0127). A refusal restores nothing, and the error says why.
func runRestore(log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	dir := fs.String("dir", defaultDir, "the signer's directory, mode 0700")
	hostID := fs.String("host-id", "", "the host ID of the signer's Node, which root's request must name")
	bundle := fs.String("bundle", "", "file holding the base64 text of the sealed bundle mvmctl signer bundle wrote")
	authz := fs.String("authorisation", "", "file holding root's signed restore request, which mvmctl signer restore wrote")
	recovery := fs.String("recovery-key", "", "the recovery key file")
	pass := fs.String("passphrase-file", "", "file holding the recovery key's passphrase")
	_ = fs.Parse(args)
	if *hostID == "" || *bundle == "" || *authz == "" || *recovery == "" || *pass == "" {
		return errors.New("--host-id, --bundle, --authorisation, --recovery-key and --passphrase-file are required")
	}
	text, err := os.ReadFile(*bundle)
	if err != nil {
		return err
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
	if err != nil {
		return fmt.Errorf("--bundle holds no base64 text: %w", err)
	}
	req, err := os.ReadFile(*authz)
	if err != nil {
		return err
	}
	s, err := open(log, *dir)
	if err != nil {
		return err
	}
	if err := s.Restore(signer.RestoreOptions{HostID: *hostID, Bundle: sealed, Authorisation: req, RecoveryKey: *recovery, PassphraseFile: *pass}); err != nil {
		return fmt.Errorf("restored nothing: %w", err)
	}
	return nil
}
