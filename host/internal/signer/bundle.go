package signer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/garamsh/naru/lib/identity"
)

// bundleInfo binds a bundle to the recovery key: it opens under no other purpose.
var bundleInfo = []byte("naru-signer bundle v1")

// Bundle returns every authority key sealed to the recovery key's X25519 public half, for a
// request root signed. Only the recovery key opens it.
func (s *Signer) Bundle(signed []byte) ([]byte, error) {
	var req struct{}
	who, a, err := s.authorise(signed, identity.ActionBundle, &req, identity.RoleRoot)
	if err != nil {
		return nil, err
	}
	sealed, err := sealBundle(a, a.recovery, bundleInfo)
	if err != nil {
		return nil, err
	}
	s.log.Info("produced the authority bundle", "requested_by", who.Subject, "requested_by_serial", who.Serial)
	return sealed, nil
}

func sealBundle(a *authorities, to identity.RecoveryPublic, info []byte) ([]byte, error) {
	key, err := to.SealKey()
	if err != nil {
		return nil, err
	}
	plain, err := a.marshalBundle()
	if err != nil {
		return nil, err
	}
	return identity.Seal(key, plain, info)
}

// RestoreOptions is what Restore takes (naru ADR 0127): the host ID of the signer's Node, the sealed
// bundle, root's signed ActionRestore request that names both, and the paths on the signer's host
// of the recovery key file and of the file holding its passphrase.
type RestoreOptions struct {
	HostID         string
	Bundle         []byte
	Authorisation  []byte
	RecoveryKey    string
	PassphraseFile string
}

// Restore fills a blank directory from a sealed bundle. The recovery key opens the bundle, and
// root, whose certificate the bundle's own authorities must vouch for, authorises it for this
// bundle and this host, for at most identity.MaxRestoreTTL from the request's NotBefore. It
// restores once per blank directory: the same request and bundle restore another blank signer of
// that host ID until the request expires, so the operator removes spec.signer.restore once the
// signer is restored (naru ADR 0127). The restored revocation list records the request's nonce until
// its expiry, for the signer's peers through orch's sync; that record is not a replay guard. The
// restored authorities are the ones the host certificates already issued chain to. A request that
// fails a check restores nothing.
func (s *Signer) Restore(opts RestoreOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auth != nil {
		return ErrInitialised
	}
	now := s.now()
	a, req, expiresAt, err := s.openBundleFor(opts, now)
	if err != nil {
		return err
	}
	crl := a.successor(now)
	crl.Nonces[req.Nonce] = expiresAt
	if err := a.signCRL(crl); err != nil {
		return err
	}
	if err := a.save(s.dir); err != nil {
		return err
	}
	s.auth = a
	s.log.Info("restored the authorities from a bundle", "bundle_sha256", req.BundleSHA256, "host_id", req.HostID, "nonce", req.Nonce)
	return nil
}

// openBundleFor opens the bundle with the recovery key opts names, and checks that the
// authorisation is root's under the bundle's own authorities, names this bundle and this host,
// was signed no more than identity.MaxRestoreSkew ahead of now, lives at most
// identity.MaxRestoreTTL from its NotBefore, and carries a nonce the bundle's list has not
// recorded. A bundle the request names predates the request, so its list holds the nonce only
// when root signed the nonce twice. It returns the request and its expiry.
func (s *Signer) openBundleFor(opts RestoreOptions, now time.Time) (*authorities, identity.RestoreRequest, time.Time, error) {
	var req identity.RestoreRequest
	fail := func(err error) (*authorities, identity.RestoreRequest, time.Time, error) {
		return nil, identity.RestoreRequest{}, time.Time{}, err
	}
	keyFile, err := readSmall(opts.RecoveryKey)
	if err != nil {
		return fail(fmt.Errorf("%w: read the recovery key: %w", ErrBadRequest, err))
	}
	passphrase, err := readSmall(opts.PassphraseFile)
	if err != nil {
		return fail(fmt.Errorf("%w: read the passphrase file: %w", ErrBadRequest, err))
	}
	recovery, err := identity.DecryptRecovery(strings.TrimRight(string(passphrase), "\r\n"), keyFile)
	if err != nil {
		return fail(err)
	}
	plain, err := identity.Open(recovery.X25519, opts.Bundle, bundleInfo)
	if err != nil {
		return fail(err)
	}
	a, err := parseBundle(plain)
	if err != nil {
		return fail(err)
	}
	who, raw, err := identity.VerifyRequest(opts.Authorisation, identity.ActionRestore, a.operatorPool(), &a.crl, now)
	if err != nil {
		return fail(err)
	}
	if who.Role != identity.RoleRoot {
		return fail(fmt.Errorf("%w: %s may not restore", ErrForbidden, who.Role))
	}
	if err := decode(raw, &req); err != nil {
		return fail(err)
	}
	if sum := sha256.Sum256(opts.Bundle); req.BundleSHA256 != hex.EncodeToString(sum[:]) {
		return fail(fmt.Errorf("%w: the request names another bundle", ErrBadRequest))
	}
	if req.HostID != opts.HostID {
		return fail(fmt.Errorf("%w: the request is for host %q, not %q", ErrForbidden, req.HostID, opts.HostID))
	}
	expiresAt, err := identity.RequestExpiry(opts.Authorisation)
	if err != nil {
		return fail(err)
	}
	if req.NotBefore.Sub(now) > identity.MaxRestoreSkew {
		return fail(fmt.Errorf("%w: the request's notBefore %s is more than %s ahead of this signer's clock", ErrBadRequest, req.NotBefore.UTC().Format(time.RFC3339), identity.MaxRestoreSkew))
	}
	if expiresAt.Sub(req.NotBefore) > identity.MaxRestoreTTL {
		return fail(fmt.Errorf("%w: the request lives from %s to %s, more than %s", ErrBadRequest, req.NotBefore.UTC().Format(time.RFC3339), expiresAt.UTC().Format(time.RFC3339), identity.MaxRestoreTTL))
	}
	if len(req.Nonce) < identity.MinNonceLen || len(req.Nonce) > identity.MaxNonceLen {
		return fail(fmt.Errorf("%w: the nonce is not %d to %d characters", ErrBadRequest, identity.MinNonceLen, identity.MaxNonceLen))
	}
	if a.crl.Used(req.Nonce, now) {
		return fail(fmt.Errorf("%w: the bundle's revocation list already records the request's nonce", ErrForbidden))
	}
	return a, req, expiresAt, nil
}

// maxSmallFile bounds a file the signer reads on a caller's word.
const maxSmallFile = 64 << 10

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxSmallFile))
}
