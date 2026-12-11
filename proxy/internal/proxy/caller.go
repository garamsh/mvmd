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

// requireCaller makes conf's handshake take only a client that presents a certificate of the
// caller named want.
func (c *callers) requireCaller(conf *tls.Config, want string) {
	conf.ClientAuth = tls.RequireAndVerifyClientCert
	conf.ClientCAs = c.pool
	conf.VerifyConnection = func(cs tls.ConnectionState) error { return c.admit(cs.VerifiedChains, want) }
}
