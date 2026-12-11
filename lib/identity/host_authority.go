package identity

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
)

// hostAuthorityContext keeps a signature over the host authority apart from every other use of the
// revocation key, whose lists are signed as JSON (naru ADR 0136).
const hostAuthorityContext = "naru-host-authority\n"

// SignHostAuthority signs the host authority's certificate, DER, with the revocation key, which
// must be Ed25519.
func SignHostAuthority(key crypto.Signer, der []byte) ([]byte, error) {
	if _, ok := key.Public().(ed25519.PublicKey); !ok {
		return nil, fmt.Errorf("the revocation key is %T, not Ed25519", key.Public())
	}
	return key.Sign(rand.Reader, append([]byte(hostAuthorityContext), der...), crypto.Hash(0))
}

// SignedHostAuthority returns the host authority of a, when the holder of the revocation key whose
// public half is key signed it and it is a self-signed authority.
func SignedHostAuthority(key ed25519.PublicKey, a Authorities) (*x509.Certificate, error) {
	if !ed25519.Verify(key, append([]byte(hostAuthorityContext), a.Host...), a.HostSignature) {
		return nil, errors.New("the revocation key did not sign the host authority")
	}
	c, err := x509.ParseCertificate(a.Host)
	if err != nil {
		return nil, fmt.Errorf("the host authority: %w", err)
	}
	if !c.IsCA || c.CheckSignatureFrom(c) != nil {
		return nil, errors.New("the host authority is not a self-signed authority")
	}
	return c, nil
}
