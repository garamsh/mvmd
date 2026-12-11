package identity

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
)

// KeyPinnedRoots returns the roots a client that trusts the authorities in anchors verifies a
// server's chain against (naru ADR 0124): the anchors, and each certificate the server presents that
// Resigns one of them, a re-signing of an authority under the same key. A chain is verified at a
// time each of its certificates is in force, so an anchor that has ended is no root. So a client's
// file of an authority outlives a re-signing with no edit, and a certificate of the authority's
// name under another key is never a root.
func KeyPinnedRoots(anchors, presented []*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, a := range anchors {
		pool.AddCert(a)
	}
	for _, c := range presented {
		if Resigns(c, anchors) {
			pool.AddCert(c)
		}
	}
	return pool
}

// KeyPinnedTLS returns a client TLS config, TLS 1.3, that trusts a server whose chain verifies for
// server authentication against KeyPinnedRoots of anchors and the certificates it presents, and
// whose leaf names name. It presents cert when it is not nil. The built-in verification is replaced
// by that check, so the config checks no revocation, as one of RootCAs does not.
func KeyPinnedTLS(anchors []*x509.Certificate, name string, cert *tls.Certificate) (*tls.Config, error) {
	if len(anchors) == 0 {
		return nil, errors.New("no authority to trust")
	}
	c := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("the server presented no certificate")
		}
		roots := KeyPinnedRoots(anchors, cs.PeerCertificates[1:])
		return PeerCheck{Roots: roots, Usage: x509.ExtKeyUsageServerAuth, Names: []string{name}}.VerifyConnection(cs)
	}
	if cert != nil {
		c.Certificates = []tls.Certificate{*cert}
	}
	return c, nil
}
