package command_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/layout/pki"
	"github.com/garamsh/naru/lib/wire"
	"github.com/garamsh/naru/naructl/internal/client"
)

// authority is a TEST-ONLY authority of the deployment, made once and written under dep.ca/<sub>
// as ca.pem and ca.key. naructl makes no authority (naru ADR 0125 item 8): the fakes that stand for a
// Node's API ("api") and a host's ("host") serve and verify their clients with these.
func (dep deployment) authority(t *testing.T, sub string) *pki.CA {
	t.Helper()
	if ca, ok := dep.cas[sub]; ok {
		return ca
	}
	ca, err := pki.New("naru-test-" + sub)
	require.NoError(t, err)
	dir := filepath.Join(dep.ca, sub)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ca.pem"), ca.CertPEM, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ca.key"), ca.KeyPEM, 0o600))
	dep.cas[sub] = ca
	return ca
}

// roleOrganizations are the Organizations a client file's certificate carries for its role: the
// Node API's (naru ADR 0017) and the host API's (naru ADR 0028).
var roleOrganizations = map[string]map[string]string{
	"api":  {"admin": "naru:admin", "reader": "naru:reader"},
	"host": {"provisioner": "naru:host-provisioner", "reader": "naru:host-reader"},
}

// clientFile writes to out a client file of role, issued by the deployment's sub authority, for
// endpoint, as one an authority that spec.api.clientCA or a host's client CA names gives an
// operator; naructl writes no such file.
func (dep deployment) clientFile(t *testing.T, sub, role, endpoint, out string) {
	t.Helper()
	org, ok := roleOrganizations[sub][role]
	require.True(t, ok, "no role %s of %s", role, sub)
	ca := dep.authority(t, sub)
	port := wire.NodeAPIPort
	if sub == "host" {
		port = wire.HostAPIPort
	}
	addr, err := client.AddressPort(endpoint, port)
	require.NoError(t, err)
	cert, key := clientPair(t, ca, "naru-"+role, org)
	f := client.File{Endpoints: []string{addr}, CA: string(ca.CertPEM), Certificate: cert, Key: key}
	require.NoError(t, f.Write(out))
}

// clientPair is a client certificate of ca with CN cn and the Organization org, and its key, PEM.
func clientPair(t *testing.T, ca *pki.CA, cn, org string) (cert, key string) {
	t.Helper()
	cb, _ := pem.Decode(ca.CertPEM)
	require.NotNil(t, cb)
	issuer, err := x509.ParseCertificate(cb.Bytes)
	require.NoError(t, err)
	kb, _ := pem.Decode(ca.KeyPEM)
	require.NotNil(t, kb)
	issuerKey, err := x509.ParseECPrivateKey(kb.Bytes)
	require.NoError(t, err)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn, Organization: []string{org}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, issuer, &k.PublicKey, issuerKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(k)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}
