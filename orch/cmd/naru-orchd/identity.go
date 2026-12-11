package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/orchapi"
	"github.com/garamsh/mvmd/orch/internal/hostclient"
	"github.com/garamsh/mvmd/orch/internal/signer"
	"github.com/garamsh/mvmd/orch/internal/snapshot"
)

// crlTTL is how long a revocation list is used before orch asks the signer for a fresh one.
const crlTTL = 30 * time.Second

// readRevocationKey parses the Ed25519 public key in keyFile (PKIX, PEM) that verifies the
// revocation list.
func readRevocationKey(keyFile string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read the revocation public key: %w", err)
	}
	return identity.ParseRevocationPublic(data)
}

// newRevocations keeps the signer's revocation list, which key verifies, for every check orch
// makes of a certificate: its callers' and the hosts'. A list that cannot be refreshed is used for
// maxAge and then refused.
func newRevocations(sg *signer.Client, key ed25519.PublicKey, maxAge time.Duration, log *slog.Logger) *identity.RevocationList {
	return &identity.RevocationList{Source: sg, Key: key, TTL: crlTTL, MaxAge: maxAge, Now: time.Now, Log: log}
}

// newSealer seals snapshots to the recovery public key in path, the file naructl orch init wrote.
// An empty path gives no sealer, so no snapshot is written.
func newSealer(path string) (snapshot.Sealer, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the recovery public key: %w", err)
	}
	pub, err := identity.ParseRecoveryPublic(data)
	if err != nil {
		return nil, err
	}
	k, err := pub.SealKey()
	if err != nil {
		return nil, err
	}
	return snapshot.SealTo(k), nil
}

// newHostHTTP is the HTTP client the groups engine drives the hosts' APIs with. It presents the
// pair in certFile and keyFile as they stand, orch's own renewed identity unless the operator
// names another, and trusts the authority in caFile with the re-signings in store, read again at a
// handshake when one has changed (naru ADR 0123).
func newHostHTTP(certFile, keyFile, caFile, store string) (*http.Client, error) {
	pair, err := identity.NewFilePair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load the host API client pair: %w", err)
	}
	roots, err := identity.NewFilePool(caFile, store)
	if err != nil {
		return nil, fmt.Errorf("read the host API authority: %w", err)
	}
	conf := orchapi.TrustCA(roots.Current(), nil)
	conf.GetClientCertificate = pair.GetClientCertificate
	hc := orchapi.HTTPClient(conf, 30*time.Second)
	tr, ok := hc.Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("the host API client has no HTTP transport")
	}
	hc.Transport = &hostclient.Transport{Transport: tr, Roots: roots.Current}
	return hc, nil
}
