package signer_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/host/internal/signer"
	"github.com/garamsh/mvmd/lib/identity"
)

// replicateRequest is root's request for the authorities sealed to a fresh X25519 key.
func replicateRequest(t *testing.T, e *env, c *clock) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	return signedAt(t, e.rootID, c, identity.ActionReplicate, identity.ReplicateRequest{HostID: "signer-b", X25519: key.PublicKey().Bytes()})
}

// untilAuthoritiesDue moves c to an hour after the signer's authorities are due to be signed again.
func untilAuthoritiesDue(t *testing.T, s *signer.Signer, c *clock) {
	t.Helper()
	served, err := s.Authorities()
	require.NoError(t, err)
	c.advance(identity.RenewsBy(parseCert(t, served.Host)).Sub(c.now()) + time.Hour)
}

func TestEverySignatureTheSignerMakesGoesThroughItsKeysCryptoSigner(t *testing.T) {
	e := newEnv(t)
	var c clock
	s := openClocked(t, e.dir, &c)
	signs := signer.CountSignatures(s)
	signedBy := func(name, what string, act func() error) {
		t.Helper()
		before := signs[name].Load()
		require.NoError(t, act(), what)
		assert.Greater(t, signs[name].Load(), before, "%s is signed through the %s key's crypto.Signer", what, name)
	}

	var op person
	signedBy("operator", "an operator's certificate", func() error {
		key := newKey(t)
		issued, err := s.IssueOperator(signedAt(t, e.rootID, &c, identity.ActionIssueOperator, identity.IssueRequest{Name: "alice", Role: identity.RoleOperator, CSR: csrFor(t, key)}))
		if err == nil {
			op = person{key: key, cert: parseCert(t, issued.Certificate)}
		}
		return err
	})
	signedBy("host", "a host's certificate", func() error {
		var req identity.HostRequest
		require.NoError(t, json.Unmarshal(e.hostRequest(op, "host-1", newKey(t), c.now().Add(time.Hour)), &req))
		_, err := s.IssueHost(req)
		return err
	})
	signedBy("orch", "the signer's peer certificate", func() error {
		_, err := s.PeerTLSConfig([]string{"127.0.0.1"})
		return err
	})
	var tok identity.CallerToken
	signedBy("operator", "a caller's registration token", func() (err error) {
		tok, err = s.IssueCallerToken(signedAt(t, e.rootID, &c, identity.ActionIssueCallerToken, identity.CallerTokenRequest{Name: "ws-provider"}))
		return err
	})
	var caller person
	signedBy("operator", "a caller's registration", func() error {
		key := newKey(t)
		issued, err := s.RegisterCaller(identity.CallerRegistration{Token: tok.Token, CSR: csrFor(t, key)})
		if err == nil {
			caller = person{key: key, cert: parseCert(t, issued.Certificate)}
		}
		return err
	})
	c.advance(61 * 24 * time.Hour)
	signedBy("operator", "a caller's renewal", func() error {
		_, err := s.RenewCaller(renewal(t, caller, newKey(t), &c))
		return err
	})
	signedBy("revocation", "the revocation list", func() error {
		_, err := s.Revoke(signedAt(t, e.rootID, &c, identity.ActionRevoke, identity.RevokeRequest{Serial: identity.SerialOf(op.cert)}))
		return err
	})
	_, err := s.Bundle(signedAt(t, e.rootID, &c, identity.ActionBundle, struct{}{}))
	require.NoError(t, err, "the bundle carries a key the signer holds the bytes of")
	_, err = s.Replicate(replicateRequest(t, e, &c))
	require.NoError(t, err, "and so does a replica")

	untilAuthoritiesDue(t, s, &c)
	before := map[string]int64{}
	for name, n := range signs {
		before[name] = n.Load()
	}
	names, err := s.RenewAuthorities()
	require.NoError(t, err)
	require.Equal(t, []string{"host", "operator", "orch"}, names)
	for _, name := range names {
		assert.Greater(t, signs[name].Load(), before[name], "the %s authority signs itself again through its crypto.Signer", name)
	}
	served, err := s.Authorities()
	require.NoError(t, err)
	kept, err := openAt(t, e.dir).Authorities()
	require.NoError(t, err)
	assert.Equal(t, served, kept, "the directory written from the keys behind crypto.Signer opens again")
}

// digests is the SHA-256 of each file in dir, so a comparison prints no key.
func digests(t *testing.T, dir string) map[string][32]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	out := map[string][32]byte{}
	for _, entry := range entries {
		if entry.Type().IsRegular() {
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			require.NoError(t, err)
			out[entry.Name()] = sha256.Sum256(data)
		}
	}
	return out
}

func TestAKeyTheSignerHoldsOnlyThroughCryptoSignerSignsButIsNeverWrittenOut(t *testing.T) {
	e := newEnv(t)
	var c clock
	s := openClocked(t, e.dir, &c)
	signer.HoldKeysOutside(s)

	_, err := s.Bundle(signedAt(t, e.rootID, &c, identity.ActionBundle, struct{}{}))
	assert.ErrorIs(t, err, signer.ErrKeyNotExported, "the bundle")
	_, err = s.Replicate(replicateRequest(t, e, &c))
	assert.ErrorIs(t, err, signer.ErrKeyNotExported, "a replica")
	_, err = s.IssueOperator(signedAt(t, e.rootID, &c, identity.ActionIssueOperator, identity.IssueRequest{Name: "alice", Role: identity.RoleOperator, CSR: csrFor(t, newKey(t))}))
	require.NoError(t, err, "control: the key still signs")

	files := digests(t, e.dir)
	untilAuthoritiesDue(t, s, &c)
	_, err = s.RenewAuthorities()
	assert.ErrorIs(t, err, signer.ErrKeyNotExported, "the directory")
	assert.Equal(t, files, digests(t, e.dir), "a refused write leaves the directory as it was")
}
