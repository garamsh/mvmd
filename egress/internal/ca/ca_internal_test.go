package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/egressapi"
)

// signed returns a leaf the CA's own key signs for the names and addresses given, past Leaf's own
// check, so that what refuses it is the CA's name constraints alone.
func signed(t *testing.T, c *CA, names []string, ips []net.IP) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := serialNumber()
	require.NoError(t, err)
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "leaf"},
		DNSNames:     names,
		IPAddresses:  ips,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, c.cert, &key.PublicKey, c.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return leaf
}

func TestCA_NameConstraintsRefuseALeafForANameOutsideThem(t *testing.T) {
	var hosts []egressapi.Destination
	for _, h := range []string{"api.example.com", "*.github.com"} {
		d, err := egressapi.ParseDestination(h)
		require.NoError(t, err)
		hosts = append(hosts, d)
	}
	c, err := New("ws", hosts, time.Now())
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(c.cert)
	// No DNSName: the constraints apply to every name and address a leaf holds, whatever is asked.
	verify := func(leaf *x509.Certificate) error {
		_, err := leaf.Verify(x509.VerifyOptions{Roots: pool})
		return err
	}

	for _, name := range []string{"api.example.com", "objects.github.com", "a.b.github.com"} {
		assert.NoError(t, verify(signed(t, c, []string{name}, nil)), "control: %s is inside the constraints", name)
	}
	tests := []struct {
		name  string
		names []string
		ips   []net.IP
	}{
		{"another domain", []string{"evil.example.net"}, nil},
		{"a sibling of an exact name", []string{"www.example.com"}, nil},
		{"the name a wildcard is below", []string{"github.com"}, nil},
		{"an inside name beside an outside one", []string{"api.example.com", "evil.example.net"}, nil},
		{"an IPv4 address", []string{"api.example.com"}, []net.IP{net.ParseIP("192.0.2.1")}},
		{"an IPv6 address", []string{"api.example.com"}, []net.IP{net.ParseIP("2001:db8::1")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verify(signed(t, c, tt.names, tt.ips))
			var invalid x509.CertificateInvalidError
			require.True(t, errors.As(err, &invalid), "the leaf verified, or failed for another reason: %v", err)
			assert.Equal(t, x509.CANotAuthorizedForThisName, invalid.Reason)
		})
	}
}
