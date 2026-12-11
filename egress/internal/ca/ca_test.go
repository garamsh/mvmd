package ca_test

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/egress/internal/ca"
	"github.com/garamsh/mvmd/lib/egressapi"
)

func destinations(t *testing.T, hosts ...string) []egressapi.Destination {
	var out []egressapi.Destination
	for _, h := range hosts {
		d, err := egressapi.ParseDestination(h)
		require.NoError(t, err)
		out = append(out, d)
	}
	return out
}

// roots returns a pool holding only the certificate c answers.
func roots(t *testing.T, c *ca.CA) *x509.CertPool {
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(c.CertificatePEM()))
	return pool
}

func TestCA_LeafVerifiesForTheHostItWasMadeFor(t *testing.T) {
	now := time.Now()
	c, err := ca.New("ws", destinations(t, "api.example.com", "*.github.com"), now)
	require.NoError(t, err)

	for _, host := range []string{"api.example.com", "objects.github.com"} {
		leaf, err := c.Leaf(host, 443, now)
		require.NoError(t, err)
		_, err = leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots(t, c), DNSName: host, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		assert.NoError(t, err, host)
		assert.LessOrEqual(t, leaf.Leaf.NotAfter.Sub(now), 24*time.Hour, "a leaf is short-lived")
	}
}

func TestCA_LeafRefusesAHostItWasNotMadeFor(t *testing.T) {
	now := time.Now()
	c, err := ca.New("ws", destinations(t, "api.example.com", "*.github.com"), now)
	require.NoError(t, err)

	_, err = c.Leaf("api.example.com", 443, now)
	require.NoError(t, err, "control: the CA issues for a host it was made for")
	for _, tt := range []struct {
		host string
		port uint16
	}{{"evil.example.net", 443}, {"github.com", 443}, {"api.example.com", 8443}} {
		_, err := c.Leaf(tt.host, tt.port, now)
		assert.ErrorIs(t, err, ca.ErrNotCovered, "%s:%d", tt.host, tt.port)
	}
}

func TestCA_LeafIsCachedUntilItNearsItsEnd(t *testing.T) {
	now := time.Now()
	c, err := ca.New("ws", destinations(t, "api.example.com"), now)
	require.NoError(t, err)

	first, err := c.Leaf("api.example.com", 443, now)
	require.NoError(t, err)
	again, err := c.Leaf("api.example.com", 443, now.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, first.Leaf.SerialNumber, again.Leaf.SerialNumber, "a leaf with time left is used again")
	renewed, err := c.Leaf("api.example.com", 443, now.Add(23*time.Hour+30*time.Minute))
	require.NoError(t, err)
	assert.NotEqual(t, first.Leaf.SerialNumber, renewed.Leaf.SerialNumber, "a leaf near its end is replaced")
}

func TestCA_RefusesToBeMadeForNoHost(t *testing.T) {
	_, err := ca.New("ws", nil, time.Now())
	assert.Error(t, err, "a CA with no permitted name would be constrained by nothing")
}

func TestStore_KeepsACAAcrossARestartInAFileOnlyItsUserReads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := time.Now()
	c, err := ca.New("ws", destinations(t, "api.example.com", "*.github.com:8443"), now)
	require.NoError(t, err)
	require.NoError(t, ca.NewStore(dir).Save("ws", c))

	di, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm(), "the state directory")
	fi, err := os.Stat(filepath.Join(dir, "ws.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), "the file holding the key")

	loaded, err := ca.NewStore(dir).LoadAll()
	require.NoError(t, err)
	require.Contains(t, loaded, "ws")
	again := loaded["ws"]
	assert.Equal(t, c.CertificatePEM(), again.CertificatePEM(), "the same certificate after a restart")
	assert.Equal(t, c.Hosts(), again.Hosts())
	leaf, err := again.Leaf("x.github.com", 8443, now)
	require.NoError(t, err, "the loaded CA signs with the key it was saved with")
	_, err = leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots(t, c), DNSName: "x.github.com", CurrentTime: now})
	assert.NoError(t, err, "a leaf of the loaded CA verifies against the certificate the guest already trusts")
}

func TestStore_RemoveDeletesTheCA(t *testing.T) {
	dir := t.TempDir()
	s := ca.NewStore(dir)
	c, err := ca.New("ws", destinations(t, "api.example.com"), time.Now())
	require.NoError(t, err)
	require.NoError(t, s.Save("ws", c))
	loaded, err := s.LoadAll()
	require.NoError(t, err)
	require.Contains(t, loaded, "ws", "control: the store holds the CA before the removal")

	require.NoError(t, s.Remove("ws"))
	loaded, err = s.LoadAll()
	require.NoError(t, err)
	assert.Empty(t, loaded)
	assert.NoError(t, s.Remove("ws"), "removing a CA the store does not hold")
}

func TestStore_LoadAllRefusesAFileThatIsNotACA(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ws.json"), []byte(`{"hosts":["api.example.com"]}`), 0o600))
	_, err := ca.NewStore(dir).LoadAll()
	assert.ErrorContains(t, err, "ws.json")
}

func TestStore_LoadAllOfNoDirectoryIsEmpty(t *testing.T) {
	loaded, err := ca.NewStore(filepath.Join(t.TempDir(), "absent")).LoadAll()
	require.NoError(t, err)
	assert.Empty(t, loaded)
}

func TestCA_CertificatePEMIsOneCertificate(t *testing.T) {
	c, err := ca.New("ws", destinations(t, "api.example.com"), time.Now())
	require.NoError(t, err)
	block, rest := pem.Decode(c.CertificatePEM())
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE", block.Type)
	assert.Empty(t, rest)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.True(t, cert.IsCA)
	assert.True(t, cert.PermittedDNSDomainsCritical)
	assert.Equal(t, []string{"api.example.com"}, cert.PermittedDNSDomains)
}
