package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/garamsh/mvmd/host/internal/api"
	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/orchapi"
)

// crlTTL is how long hostd uses a revocation list before it asks for a fresh one.
const crlTTL = 30 * time.Second

// revocationConfig is what the flags say of the revocation list (naru ADR 0062).
type revocationConfig struct {
	keyFile      string
	maxAge       time.Duration
	signerSocket string
	orchURL      string
	orchCA       string
	file         string
	seedFile     string
}

// newRevocations builds the list hostd checks every client and every orch call against. It is nil,
// and logged, when no revocation key is given: such a host checks no revocation. A key with no
// source to fetch the list from is an error, because the host would refuse every client.
func newRevocations(c revocationConfig, log *slog.Logger) (*identity.RevocationList, error) {
	if c.keyFile == "" {
		log.Warn("no revocation public key: client certificates are checked against the client CA only, not against the revocation list")
		return nil, nil
	}
	data, err := os.ReadFile(c.keyFile)
	if err != nil {
		return nil, fmt.Errorf("read the revocation public key: %w", err)
	}
	key, err := identity.ParseRevocationPublic(data)
	if err != nil {
		return nil, err
	}
	var seed []byte
	if c.seedFile != "" {
		if seed, err = os.ReadFile(c.seedFile); err != nil {
			return nil, fmt.Errorf("read the revocation list delivered with the configuration: %w", err)
		}
	}
	var src identity.CRLSource
	switch {
	case c.signerSocket != "":
		src = identity.SocketSource{Path: c.signerSocket}
	case c.orchURL != "" && c.orchCA != "":
		if src, err = orchapi.RevocationSource(c.orchURL, c.orchCA); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("--revocation-public-key needs the signer's socket or --orch-url and --orch-ca-sha256 to fetch the list from")
	}
	return &identity.RevocationList{Source: src, Key: key, TTL: crlTTL, MaxAge: c.maxAge, File: c.file, Seed: seed, Now: time.Now, Log: log}, nil
}

// prefetch takes the list once at start, so a host that cannot get one says so in its log before
// the first client is refused.
func prefetch(ctx context.Context, list *identity.RevocationList, log *slog.Logger) {
	if list == nil {
		return
	}
	if _, err := list.Current(ctx); err != nil {
		log.Warn("no usable revocation list yet: every client is refused until one is had", "err", err.Error())
		return
	}
	st := list.Status()
	log.Info("revocation list", "seq", st.Seq, "fetched", st.FetchedAt.Format(time.RFC3339))
}

// ownCertificateInterval is how often a running hostd checks its own certificates again.
const ownCertificateInterval = time.Minute

// checkOwnCertificates returns identity.ErrRevoked, naming the file and the serial, when a
// certificate in any of files is on list: a host whose seed or stored configuration carries a key
// the signer revoked must not serve with it. A file that is not there is skipped, a nil list
// revokes nothing, and a list that cannot be had is not a verdict (the error is returned plain, for
// the caller to retry).
func checkOwnCertificates(ctx context.Context, list *identity.RevocationList, files ...string) error {
	if list == nil {
		return nil
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", file, err)
		}
		var chain []*x509.Certificate
		for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return fmt.Errorf("parse %s: %w", file, err)
			}
			chain = append(chain, cert)
		}
		if len(chain) == 0 {
			continue
		}
		if err := list.Check(ctx, [][]*x509.Certificate{chain}); err != nil {
			if errors.Is(err, identity.ErrRevoked) {
				return fmt.Errorf("the certificate in %s (subject %s) is on the revocation list, so its key is not used: %w", file, chain[0].Subject.CommonName, err)
			}
			return err
		}
	}
	return nil
}

// refuseRevokedKey checks the host's own certificates, as files names them now, every interval, and calls fail with the reason
// when one is revoked. A list that cannot be had is logged, and the check retried. It returns when
// one is revoked and when ctx ends.
func refuseRevokedKey(ctx context.Context, list *identity.RevocationList, interval time.Duration, log *slog.Logger, fail func(error), files func() []string) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := checkOwnCertificates(ctx, list, files()...)
		switch {
		case err == nil:
		case errors.Is(err, identity.ErrRevoked):
			fail(err)
			return
		case ctx.Err() == nil:
			log.Warn("cannot check the host's own certificates against the revocation list yet", "err", err.Error())
		}
	}
}

// servingStore is where a delivered or renewed serving pair is kept and served from: none on a
// Node whose signer issues the pair hostd serves (--signer-pair, naru ADR 0125), so that pair stands
// over a serving.pem kept from before, and a delivery is refused.
func servingStore(hostKey string, signerPair bool) string {
	if signerPair {
		return ""
	}
	return storedServingPath(hostKey)
}

// startServing is the pair the host API starts with: chooseServing's over servingStore, which on a
// Node whose signer issues the pair also follows its files, since the signer renews it in place and
// revokes the old serial as it does, and no init restarts hostd on the change (ADR 0091 item 4).
func startServing(ctx context.Context, list *identity.RevocationList, log *slog.Logger, certFile, keyFile, hostKey string, signerPair bool) (*api.Serving, error) {
	s, err := chooseServing(ctx, list, log, certFile, keyFile, servingStore(hostKey, signerPair))
	if err != nil || !signerPair {
		return s, err
	}
	if err := s.Follow(); err != nil {
		return nil, fmt.Errorf("follow the signer's pair: %w", err)
	}
	return s, nil
}

// startAdmittedServing is the pair the host API starts with on a host that runs no signer
// (--admitted-pair, ADR 0092): the pair a delivery stored, which is the certificate its admission had
// the signer issue and each renewal after it, when there is one and it is not revoked, else none, and
// the host API refuses every handshake until the enrollment delivers the first. It returns
// identity.ErrRevoked for a stored pair that is revoked, so a host never serves with one.
func startAdmittedServing(ctx context.Context, list *identity.RevocationList, hostKey string) (*api.Serving, error) {
	stored := storedServingPath(hostKey)
	if _, err := os.Stat(stored); errors.Is(err, os.ErrNotExist) {
		return api.NewPendingServing(stored), nil
	}
	if err := checkOwnCertificates(ctx, list, stored); err != nil && errors.Is(err, identity.ErrRevoked) {
		return nil, err
	}
	return api.NewServing(stored, stored, stored)
}

// chooseServing picks the pair the host API serves at start (naru ADR 0077): the pair a rotation stored,
// when there is one and it is not revoked, else the configuration's pair at certFile and keyFile.
// It returns identity.ErrRevoked when the pair it falls to is revoked, so a host never serves with a
// revoked pair. A list that cannot be had yet is no verdict, and the periodic check retries.
func chooseServing(ctx context.Context, list *identity.RevocationList, log *slog.Logger, certFile, keyFile, stored string) (*api.Serving, error) {
	if _, err := os.Stat(stored); err == nil {
		err := checkOwnCertificates(ctx, list, stored)
		if !errors.Is(err, identity.ErrRevoked) {
			return api.NewServing(stored, stored, stored)
		}
		log.Warn("the stored serving pair is revoked, so the configuration's pair is tried", "err", err.Error())
	}
	if err := checkOwnCertificates(ctx, list, certFile); errors.Is(err, identity.ErrRevoked) {
		return nil, err
	}
	return api.NewServing(certFile, keyFile, stored)
}
