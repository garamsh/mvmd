package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/routeapi"
)

// callers is what a table checks a caller's certificate against.
type callers struct {
	pool *x509.CertPool
	crl  *identity.CRL
}

func parseCallers(t *routeapi.CallerTrust) (*callers, error) {
	if t == nil {
		return nil, errors.New("the table has no authorities to check a caller against")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(t.Authorities)) {
		return nil, errors.New("the table's caller authorities hold no certificate")
	}
	return &callers{pool: pool, crl: &identity.CRL{Serials: t.Serials, Callers: t.Revoked}}, nil
}

// admit refuses chains that are not a current certificate of the caller named want. A nil
// callers admits none.
func (c *callers) admit(chains [][]*x509.Certificate, want string) error {
	if c == nil {
		return errors.New("no authorities to check a caller against")
	}
	who, err := identity.Authenticate(chains, c.crl)
	if err != nil {
		return err
	}
	if name, ok := identity.CallerName(who); !ok || name != want {
		return fmt.Errorf("the certificate of %s %q is not the Machine's caller's", who.Role, who.Subject)
	}
	return nil
}

// admitPeers verifies peers, the chain a client presented with its own certificate first, against
// c's authorities now, and admits it as admit does. A chain the handshake verified is verified
// again because the authorities may have changed since.
func (c *callers) admitPeers(peers []*x509.Certificate, want string) error {
	if c == nil {
		return errors.New("no authorities to check a caller against")
	}
	if len(peers) == 0 {
		return identity.ErrNoChain
	}
	inter := x509.NewCertPool()
	for _, p := range peers[1:] {
		inter.AddCert(p)
	}
	chains, err := peers[0].Verify(x509.VerifyOptions{Roots: c.pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return err
	}
	return c.admit(chains, want)
}

// admits checks a caller-only connection or request routed by host, whose client presented peers,
// as a new one is checked: the name has a route, and a caller-only route admits only a current
// certificate of its caller. A route that is no longer caller-only admits any client.
func (t *table) admits(host string, peers []*x509.Certificate) error {
	r, ok := t.lookup(host)
	if !ok {
		return fmt.Errorf("the table has no route for %s", host)
	}
	if r.Caller == "" {
		return nil
	}
	return t.callers.admitPeers(peers, r.Caller)
}

// requireCaller makes conf's handshake take only a client that presents a certificate of the
// caller named want.
func (c *callers) requireCaller(conf *tls.Config, want string) {
	conf.ClientAuth = tls.RequireAndVerifyClientCert
	conf.ClientCAs = c.pool
	conf.VerifyConnection = func(cs tls.ConnectionState) error { return c.admit(cs.VerifiedChains, want) }
}
