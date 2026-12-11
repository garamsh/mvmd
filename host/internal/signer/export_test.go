package signer

import (
	"crypto"
	"io"
	"sync/atomic"
)

// SetStageHook makes the commit of the authorities call hook before each step, and returns the
// function that puts the hook back.
func SetStageHook(hook func(step string) error) (restore func()) {
	stageHook = hook
	return func() { stageHook = nil }
}

// StatusOf is statusOf, for the tests of the package's answers.
func StatusOf(err error) int { return statusOf(err) }

// SetRenewHook makes RenewHost call hook between its verification and its lock, and returns the
// function that puts the hook back.
func SetRenewHook(hook func()) (restore func()) {
	renewHook = hook
	return func() { renewHook = nil }
}

// ErrKeyNotExported is errKeyNotExported, for the tests of a key the signer does not hold.
var ErrKeyNotExported = errKeyNotExported

// wrappedKey is a key the signer reaches through crypto.Signer alone, as it would a KMS or HSM
// key: it is not the type of the key it signs with. It counts its signatures.
type wrappedKey struct {
	key   crypto.Signer
	signs *atomic.Int64
}

func (k wrappedKey) Public() crypto.PublicKey { return k.key.Public() }

func (k wrappedKey) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	k.signs.Add(1)
	return k.key.Sign(r, digest, opts)
}

// exportedKey is a wrappedKey whose private bytes are those of the key it wraps.
type exportedKey struct{ wrappedKey }

func (k exportedKey) pkcs8() ([]byte, error) { return exportKey("wrapped", k.key) }

// CountSignatures puts each key of s behind a wrappedKey that still exports, and returns each
// one's count of signatures by name: host, operator, orch and revocation.
func CountSignatures(s *Signer) map[string]*atomic.Int64 { return wrapKeys(s, true) }

// HoldKeysOutside puts each key of s behind a wrappedKey that does not export, as a KMS key does not.
func HoldKeysOutside(s *Signer) { wrapKeys(s, false) }

func wrapKeys(s *Signer, export bool) map[string]*atomic.Int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := map[string]*atomic.Int64{}
	wrap := func(name string, key crypto.Signer) crypto.Signer {
		w := wrappedKey{key: key, signs: new(atomic.Int64)}
		counts[name] = w.signs
		if export {
			return exportedKey{w}
		}
		return w
	}
	next := *s.auth
	next.host.key = wrap("host", next.host.key)
	next.operator.key = wrap("operator", next.operator.key)
	next.orch.key = wrap("orch", next.orch.key)
	next.revocation = wrap("revocation", next.revocation)
	s.auth = &next
	return counts
}
