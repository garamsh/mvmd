package api

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"

	"github.com/garamsh/naru/lib/identity"
)

// ClientPool is the pool of authorities hostd verifies its callers and its peers through: the
// --client-ca file and the file of re-signings the agent stored from orch (naru ADR 0122), which lives
// on the data disk because init writes --client-ca afresh at each boot. Both are read again when
// either changes, and the signer's host authority the agent took for the peers (naru ADR 0136), so a refreshed authority is trusted from the next handshake on.
type ClientPool struct{ *identity.FilePool }

// NewClientPool reads base and refreshed, which together must hold a certificate. Refreshed may be
// absent, or the empty path: a host the agent has not refreshed yet trusts base alone. So may each
// of peers.
func NewClientPool(base, refreshed string, peers ...string) (*ClientPool, error) {
	p, err := identity.NewFilePool(base, append([]string{refreshed}, peers...)...)
	if err != nil {
		return nil, err
	}
	return &ClientPool{p}, nil
}

// TLSConfig is the host API's TLS configuration: it serves the pair serving holds and verifies a
// client's certificate against the pool, read again at each handshake when its files changed, and
// the revocation list when one is given. It presents after its leaf the latest certificate of the
// pool that signed it, so a person who trusts the host authority by its subject and key verifies
// the leaf through a re-signing once the certificate the person holds has ended (naru ADR 0124).
func TLSConfig(serving *Serving, pool *ClientPool, revocations *identity.RevocationList) *tls.Config {
	get := func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		pair, err := serving.GetCertificate(hello)
		if err != nil {
			return nil, err
		}
		return WithIssuer(pair, pool.Certificates()), nil
	}
	base := ServerTLS(get, pool.Current(), revocations)
	conf := base.Clone()
	conf.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := base.Clone()
		c.ClientCAs = pool.Current()
		return c, nil
	}
	return conf
}

// WithIssuer is pair with its leaf followed by the certificate of authorities that signed it and
// ends last, or pair as it is when none did.
func WithIssuer(pair *tls.Certificate, authorities []*x509.Certificate) *tls.Certificate {
	leaf := pair.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return pair
		}
	}
	var issuer *x509.Certificate
	for _, a := range authorities {
		if !a.IsCA || !bytes.Equal(a.RawSubject, leaf.RawIssuer) || leaf.CheckSignatureFrom(a) != nil {
			continue
		}
		if issuer == nil || a.NotAfter.After(issuer.NotAfter) {
			issuer = a
		}
	}
	if issuer == nil {
		return pair
	}
	out := *pair
	out.Certificate = [][]byte{pair.Certificate[0], issuer.Raw}
	out.Leaf = leaf
	return &out
}
