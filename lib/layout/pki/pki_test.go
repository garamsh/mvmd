package pki

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parse(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(certPEM)
	require.NotNil(t, b, "not PEM")
	c, err := x509.ParseCertificate(b.Bytes)
	require.NoError(t, err)
	return c
}

func TestIssue_ALeafDoesNotOutliveTheAuthority(t *testing.T) {
	ca, err := New("test")
	require.NoError(t, err)
	// An authority with an hour left: a leaf of LeafValidity would outlive it.
	ca.cert.NotAfter = time.Now().Add(time.Hour)

	p, err := ca.Server("alice", net.IPv4(192, 0, 2, 1))
	require.NoError(t, err)

	assert.False(t, parse(t, p.CertPEM).NotAfter.After(ca.cert.NotAfter), "the leaf expires with the authority at the latest")
}

func TestWriteFile_GivesAnExistingFileTheModeAndReplacesItsContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.key")
	require.NoError(t, os.WriteFile(path, []byte("old and long content"), 0o644))

	require.NoError(t, WriteFile(path, []byte("new"), 0o600))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "a key written over a 0644 file is private")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
}
