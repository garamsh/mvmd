package identity_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/identity"
)

// authorityCert is a certificate of the authority test ca for key, signed by signer, valid from
// notBefore to notAfter.
func authorityCert(t *testing.T, key, signer *ecdsa.PrivateKey, serial int64, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, signer)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

// serveChain serves TLS with a leaf for server.test that parent's key signed, presenting the leaf
// and then chain, and returns its address.
func serveChain(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, chain ...*x509.Certificate) string {
	t.Helper()
	key := newECKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "server"}, DNSNames: []string{"server.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	require.NoError(t, err)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	for _, c := range chain {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	return l.Addr().String()
}

func handshake(t *testing.T, addr string, conf *tls.Config) error {
	t.Helper()
	c, err := tls.Dial("tcp", addr, conf)
	if err == nil {
		_ = c.Close()
	}
	return err
}

func TestKeyPinnedTLSTrustsAReSigningOfTheAuthorityUnderItsKeyOnceTheFilesCertificateEnded(t *testing.T) {
	now := time.Now()
	key := newECKey(t)
	ended := authorityCert(t, key, key, 1, now.Add(-2*365*24*time.Hour), now.Add(-time.Hour)) // the person's file
	resigned := authorityCert(t, key, key, 2, now.Add(-2*time.Hour), now.Add(365*24*time.Hour))
	addr := serveChain(t, resigned, key, resigned)

	old := x509.NewCertPool()
	old.AddCert(ended)
	require.Error(t, handshake(t, addr, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: old, ServerName: "server.test"}),
		"control: a file of the ended certificate alone fails")

	conf, err := identity.KeyPinnedTLS([]*x509.Certificate{ended}, "server.test", nil)
	require.NoError(t, err)
	conf.ServerName = "server.test"
	assert.NoError(t, handshake(t, addr, conf), "the re-signing under the key the file names")

	conf, err = identity.KeyPinnedTLS([]*x509.Certificate{ended}, "other.test", nil)
	require.NoError(t, err)
	assert.Error(t, handshake(t, addr, conf), "a leaf that does not name the server")

	inForce := authorityCert(t, key, key, 3, now.Add(-time.Hour), now.Add(24*time.Hour))
	conf, err = identity.KeyPinnedTLS([]*x509.Certificate{inForce}, "server.test", nil)
	require.NoError(t, err)
	assert.NoError(t, handshake(t, serveChain(t, inForce, key), conf), "a file's certificate in force, with no chain presented")
}

func TestKeyPinnedTLSTakesNoCertificateOfTheAuthoritysNameUnderAnotherKey(t *testing.T) {
	now := time.Now()
	key, other := newECKey(t), newECKey(t)
	ended := authorityCert(t, key, key, 1, now.Add(-2*365*24*time.Hour), now.Add(-time.Hour))
	forged := authorityCert(t, other, other, 2, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	borrowed := authorityCert(t, key, other, 3, now.Add(-time.Hour), now.Add(365*24*time.Hour)) // the key, signed by another

	conf, err := identity.KeyPinnedTLS([]*x509.Certificate{ended}, "server.test", nil)
	require.NoError(t, err)
	assert.Error(t, handshake(t, serveChain(t, forged, other, forged), conf), "another key under the name")
	assert.Error(t, handshake(t, serveChain(t, borrowed, key, borrowed), conf), "the key in a certificate another key signed")

	_, err = identity.KeyPinnedTLS(nil, "server.test", nil)
	assert.Error(t, err)
}
