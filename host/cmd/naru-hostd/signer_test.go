package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/identity"
)

// signedRequest writes a request signed by a throwaway key to a file and returns its path.
func signedRequest(t *testing.T, action string, body any, expiresAt time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	data, err := identity.SignRequest(action, body, expiresAt, key, cert)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "restore.authorisation")
	require.NoError(t, os.WriteFile(file, data, 0o600))
	return file
}

// bundleFile writes sealed as base64 text, as init writes spec.signer.restore.bundle, and returns
// its path.
func bundleFile(t *testing.T, sealed []byte) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "restore.bundle")
	require.NoError(t, os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString(sealed)+"\n"), 0o644))
	return file
}

func TestReadRestore_IsTheRequestItsExpiryAndTheBundlesSHA256(t *testing.T) {
	exp := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	req := identity.RestoreRequest{
		BundleSHA256: strings.Repeat("0", 64), HostID: "control-1", Nonce: strings.Repeat("ab", identity.NonceBytes), NotBefore: exp.Add(-time.Hour),
	}
	file := signedRequest(t, identity.ActionRestore, req, exp)
	r, err := readRestore(file, bundleFile(t, []byte("sealed")))
	require.NoError(t, err)
	assert.Equal(t, "control-1", r.Request.HostID)
	assert.Equal(t, req.BundleSHA256, r.Request.BundleSHA256)
	assert.True(t, r.Request.NotBefore.Equal(req.NotBefore), "the notBefore is the request's: %s", r.Request.NotBefore)
	assert.True(t, r.ExpiresAt.Equal(exp), "the expiry is the request's: %s", r.ExpiresAt)
	sum := sha256.Sum256([]byte("sealed"))
	assert.Equal(t, hex.EncodeToString(sum[:]), r.BundleSHA256, "the SHA-256 of the sealed bytes, as the signer takes it, not of their base64 text")
}

func TestReadRestore_RefusesARequestForAnotherAction(t *testing.T) {
	file := signedRequest(t, "rotate", identity.RestoreRequest{HostID: "control-1"}, time.Now().Add(time.Hour))
	_, err := readRestore(file, bundleFile(t, []byte("sealed")))
	require.Error(t, err)
	assert.Contains(t, err.Error(), identity.ActionRestore)
}

func TestReadRestore_RefusesAFileThatIsNoSignedRequest(t *testing.T) {
	file := filepath.Join(t.TempDir(), "restore.authorisation")
	require.NoError(t, os.WriteFile(file, []byte("not a request"), 0o600))
	bundle := bundleFile(t, []byte("sealed"))
	_, err := readRestore(file, bundle)
	require.Error(t, err)
	_, err = readRestore(filepath.Join(t.TempDir(), "absent"), bundle)
	require.Error(t, err)
}

func TestReadRestore_RefusesAMissingOrUnreadableBundle(t *testing.T) {
	file := signedRequest(t, identity.ActionRestore, identity.RestoreRequest{HostID: "control-1"}, time.Now().Add(time.Hour))
	_, err := readRestore(file, filepath.Join(t.TempDir(), "absent"))
	require.ErrorContains(t, err, "the bundle")
	notBase64 := filepath.Join(t.TempDir(), "restore.bundle")
	require.NoError(t, os.WriteFile(notBase64, []byte("not base64!"), 0o644))
	_, err = readRestore(file, notBase64)
	require.ErrorContains(t, err, "base64")
}

func TestSignerNode_IsNilOnlyOnAHostThatTellsItRunsNone(t *testing.T) {
	assert.Nil(t, signerNode(signerFlags{}), "a host that runs no signer")
	n := signerNode(signerFlags{node: "naru-control-1", nodeSet: true})
	require.NotNil(t, n)
	assert.Equal(t, "naru-control-1", n.Name, "the name a restore authorisation names")
	assert.Empty(t, n.Unknown)
	assert.Nil(t, n.Restore, "a signer host whose configuration holds no restore")
	n = signerNode(signerFlags{unknown: "the seed cannot be read"})
	require.NotNil(t, n, "a host that cannot tell")
	assert.Equal(t, "the seed cannot be read", n.Unknown)

	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	file := signedRequest(t, identity.ActionRestore, identity.RestoreRequest{HostID: "control-1"}, exp)
	n = signerNode(signerFlags{node: "naru-control-1", nodeSet: true, restore: file, bundle: bundleFile(t, []byte("sealed"))})
	require.NotNil(t, n.Restore)
	r, err := n.Restore()
	require.NoError(t, err)
	assert.Equal(t, "control-1", r.Request.HostID)
	assert.True(t, r.ExpiresAt.Equal(exp))
}

func TestSignerNode_ASignerFlagWithoutANameIsAHostThatCannotTell(t *testing.T) {
	for name, f := range map[string]signerFlags{
		"an empty --signer-node":                 {nodeSet: true},
		"--signer-restore without a name":        {restore: "/run/naru-hostd/maintenance-restore.authorisation"},
		"--signer-restore-bundle without a name": {bundle: "/run/naru-hostd/maintenance-restore.bundle"},
		"an empty --signer-node with a restore":  {nodeSet: true, restore: "/run/x", bundle: "/run/y"},
	} {
		t.Run(name, func(t *testing.T) {
			n := signerNode(f)
			require.NotNil(t, n, "a signer flag is never a host that runs none")
			assert.NotEmpty(t, n.Unknown, "it refuses scopes data and all")
		})
	}
}
