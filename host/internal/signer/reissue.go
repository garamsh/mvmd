package signer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/garamsh/naru/lib/identity"
)

const (
	// maxReissueTTL bounds how far ahead a reissue request may expire, so that remembering its
	// nonce until then is bounded and a captured request goes stale.
	maxReissueTTL = 10 * time.Minute
	minNonceLen   = 2 * identity.NonceBytes
	maxNonceLen   = 128
)

// ErrReplay is returned when a reissue request's nonce was already used.
var ErrReplay = errors.New("request was already used")

// ReissueRoot issues a new root certificate for the certificate request of a request the recovery
// key signed, and revokes every serial the signer recorded as root's, so the old root is no longer
// admitted. It is for the holder of the recovery key who has lost root's person file. The request
// is once-only: its nonce is signed into the revocation list, which orch carries to every signer,
// before anything else changes.
func (s *Signer) ReissueRoot(signed []byte) (identity.Issued, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.auth
	if cur == nil {
		return identity.Issued{}, ErrNotInitialised
	}
	now := s.now()
	raw, expiresAt, err := identity.VerifyRecoveryRequest(signed, identity.ActionReissueRoot, ed25519.PublicKey(cur.recovery.Ed25519), now)
	if err != nil {
		return identity.Issued{}, err
	}
	if expiresAt.After(now.Add(maxReissueTTL)) {
		return identity.Issued{}, fmt.Errorf("%w: the request expires in more than %s", ErrBadRequest, maxReissueTTL)
	}
	var req identity.ReissueRootRequest
	if err := decode(raw, &req); err != nil {
		return identity.Issued{}, err
	}
	if len(req.Nonce) < minNonceLen || len(req.Nonce) > maxNonceLen {
		return identity.Issued{}, fmt.Errorf("%w: the nonce is not %d to %d characters", ErrBadRequest, minNonceLen, maxNonceLen)
	}
	csr, err := parseCSR(req.CSR)
	if err != nil {
		return identity.Issued{}, err
	}
	if err := s.checkSynced(now); err != nil {
		return identity.Issued{}, err
	}
	if cur.crl.Used(req.Nonce, now) {
		return identity.Issued{}, fmt.Errorf("%w: its nonce was seen", ErrReplay)
	}
	// A revocation of root by name that a signer whose clock is ahead set would refuse the root
	// issued below at once, so the request is refused while that entry stands.
	if at, ok := cur.crl.People["root"]; ok && !now.Add(-notBeforeBackoff).Truncate(time.Second).After(at) {
		return identity.Issued{}, fmt.Errorf("%w: root is revoked by name until %s, ask again after it", ErrRootRevokedAhead, at.UTC().Format(time.RFC3339))
	}

	old := slices.Sorted(func(yield func(string) bool) {
		for serial, role := range cur.issued {
			if role == string(identity.RoleRoot) && !yield(serial) {
				return
			}
		}
	})
	crl := cur.successor(now)
	crl.Nonces[req.Nonce] = expiresAt
	crl.Serials = slices.Sorted(slices.Values(slices.Concat(crl.Serials, slices.DeleteFunc(slices.Clone(old), cur.crl.Revokes))))
	// Root is revoked by name too, so a root certificate another signer issued, a renewal among
	// them (ADR 0124), is refused as well. The entry is a second before the NotBefore of the root
	// issued below, which the list does not revoke.
	crl.People = withName(crl.People, "root", now.Add(-notBeforeBackoff-time.Second))
	next := *cur
	if err := next.signCRL(crl); err != nil {
		return identity.Issued{}, err
	}
	if err := writeFile(filepath.Join(s.dir, crlFile), next.crlSigned); err != nil {
		return identity.Issued{}, err
	}
	s.auth = &next
	issued, err := issueLeaf(next.operator, now, "root", identity.RoleRoot, csr.PublicKey, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	if err != nil {
		return identity.Issued{}, err
	}
	withRoot := next.withIssued(issued.Serial, identity.RoleRoot)
	if err := writeFile(filepath.Join(s.dir, issuedFile), withRoot.marshalIssued()); err != nil {
		return identity.Issued{}, err
	}
	s.auth = withRoot
	keySum := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	recoverySum := sha256.Sum256(cur.recovery.Ed25519)
	s.log.Warn("reissued root from the recovery key", "serial", issued.Serial, "key_sha256", hex.EncodeToString(keySum[:]),
		"recovery_key_sha256", hex.EncodeToString(recoverySum[:]), "nonce", req.Nonce, "revoked_root_serials", old)
	return issued, nil
}
