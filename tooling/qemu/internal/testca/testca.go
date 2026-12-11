// Package testca is the QEMU tests' TEST-ONLY certificate authority.
package testca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"time"
)

// Authority is a TEST-ONLY authority the harness makes in Go. No product path makes one: mvmctl
// makes no authority, and a Node's pairs come from its signer or from its admission (naru ADR 0125 item 8).
// It signs what a host that runs no signer serves in the tests that need one: the host API pair of a
// fleet host the harness configures, and, on the image's Nodes, the Node API pair of a Node with no
// signer and the client files the tests reach it with.
type Authority struct {
	// CertPEM is the authority's certificate, which a client verifies the pairs it signs against.
	CertPEM []byte
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
}

// New makes an Authority named name, valid 30 days.
func New(name string) (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "naru TEST-ONLY " + name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Authority{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert: cert, key: key}, nil
}

// Serving signs a serving pair with CN cn, named cn as the signer names a Node's pair by its host ID,
// for the addresses ips, PEM. A host checks a peer's pair by that name when it fetches a volume from
// it over the mesh.
func (a *Authority) Serving(cn string, ips ...net.IP) (certPEM, keyPEM []byte, err error) {
	return a.sign(&x509.Certificate{Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn}, IPAddresses: ips,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
}

// Client signs a client pair with CN cn and the Organization org, which an API takes the role from
// (naru:admin, naru:reader), PEM.
func (a *Authority) Client(cn, org string) (certPEM, keyPEM []byte, err error) {
	return a.sign(&x509.Certificate{Subject: pkix.Name{CommonName: cn, Organization: []string{org}},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
}

func (a *Authority) sign(tmpl *x509.Certificate) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl.SerialNumber = big.NewInt(now.UnixNano())
	tmpl.NotBefore, tmpl.NotAfter = now.Add(-time.Hour), a.cert.NotAfter
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}
