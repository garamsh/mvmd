// Package ca is a workspace's certificate authority: an ECDSA P-256 CA whose critical X.509 name
// constraints permit only the destinations it was made for, and the short-lived leaf certificates
// it issues for them (ADR 0081 item 13). Its key never leaves the gateway's process and the
// gateway's state directory.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/garamsh/mvmd/lib/egressapi"
)

const (
	// authorityLife is how long a CA is valid: longer than any Machine is expected to live, since
	// the guest trusts the one certificate it was given at its first boot.
	authorityLife = 10 * 365 * 24 * time.Hour
	// leafLife is how long a leaf is valid, and leafRenew how long before its end the CA issues
	// another in its place.
	leafLife  = 24 * time.Hour
	leafRenew = time.Hour
	// skew is how far before now a certificate's validity starts, for a guest whose clock is behind.
	skew = 5 * time.Minute
	// maxLeaves bounds the leaves a CA keeps; a wildcard admits any number of names.
	maxLeaves = 1024
)

// ErrNotCovered is a leaf asked for a name the CA was not made for.
var ErrNotCovered = errors.New("the name is not one the CA was made for")

// CA is one workspace's certificate authority.
type CA struct {
	hosts []egressapi.Destination
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// New makes a CA for the workspace id that permits the names of hosts and no other: a host's name
// for an exact destination, and the names below it for a wildcard. hosts must not be empty, since
// a CA with no permitted name would be constrained by nothing.
func New(id string, hosts []egressapi.Destination, now time.Time) (*CA, error) {
	if len(hosts) == 0 {
		return nil, errors.New("a CA permits at least one host")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: "mvm-egress workspace " + id},
		NotBefore:                   now.Add(-skew),
		NotAfter:                    now.Add(authorityLife),
		KeyUsage:                    x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         permitted(hosts),
		// Every address is excluded, so the CA vouches for no IP address a leaf could name.
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{hosts: slices.Clone(hosts), cert: cert, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

// permitted returns the name constraints of hosts: a name, which X.509 reads as the name and every
// name below it, for an exact destination, and ".name", the names below it alone, for a wildcard.
func permitted(hosts []egressapi.Destination) []string {
	var out []string
	for _, h := range hosts {
		c := h.Name()
		if h.Wildcard() {
			c = "." + c
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// Hosts returns the destinations the CA was made for.
func (c *CA) Hosts() []egressapi.Destination { return slices.Clone(c.hosts) }

// Covers reports whether one of the destinations the CA was made for matches host and port.
func (c *CA) Covers(host string, port uint16) bool {
	return slices.ContainsFunc(c.hosts, func(d egressapi.Destination) bool { return d.Matches(host, port) })
}

// CertificatePEM returns the CA's certificate in PEM.
func (c *CA) CertificatePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

// Leaf returns a certificate for host on port, signed by the CA and valid for leafLife, with the
// CA's certificate after it. It returns the leaf it issued before for host while that one has more
// than leafRenew left, and ErrNotCovered for a host and port the CA was not made for.
func (c *CA) Leaf(host string, port uint16, now time.Time) (*tls.Certificate, error) {
	if !c.Covers(host, port) {
		return nil, ErrNotCovered
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.leaves[host]; ok && now.Add(leafRenew).Before(l.Leaf.NotAfter) {
		return l, nil
	}
	l, err := c.issue(host, now)
	if err != nil {
		return nil, err
	}
	if len(c.leaves) >= maxLeaves {
		clear(c.leaves)
	}
	c.leaves[host] = l
	return l, nil
}

// issue signs a new leaf for host with a key of its own, which only this process holds.
func (c *CA) issue(host string, now time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	end := now.Add(leafLife)
	if c.cert.NotAfter.Before(end) {
		end = c.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-skew),
		NotAfter:     end,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("sign a leaf for %s: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

// serialNumber returns a random serial number of 127 bits, positive as RFC 5280 requires.
func serialNumber() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
