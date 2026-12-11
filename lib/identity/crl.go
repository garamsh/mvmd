package identity

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"
)

var (
	// ErrCRLSignature is returned when a revocation list is not signed by the revocation key.
	ErrCRLSignature = errors.New("revocation list signature does not verify")
	// ErrCRLStale is returned when a revocation list is older than one already seen.
	ErrCRLStale = errors.New("revocation list is older than the last one seen")
)

// CRL lists the serials, in lowercase hexadecimal, that are no longer trusted, the nonces of the
// once-only requests the signers took and of the restores they made (a record, naru ADR 0127), each with
// the expiry of its request, and the callers revoked
// by name (naru ADR 0116), each with the NotBefore a certificate the signer issued at the revocation
// carries: every caller certificate of that name whose NotBefore is at or before it is no longer
// trusted, whichever signer issued it, and one issued later is. People are revoked by name the same
// way, apart from the callers (naru ADR 0124): a person's certificate is root's, an operator's, a
// reader's or an automation's. Seq grows with every list the signer signs.
type CRL struct {
	Seq      uint64               `json:"seq"`
	IssuedAt time.Time            `json:"issuedAt"`
	Serials  []string             `json:"serials"`
	Nonces   map[string]time.Time `json:"nonces,omitempty"`
	Callers  map[string]time.Time `json:"callers,omitempty"`
	People   map[string]time.Time `json:"people,omitempty"`
}

// CheckPerson returns ErrRevoked when the list revokes the person cert names, and cert's lineage
// began (PersonSince) at or before that, so a renewal is revoked with the certificate it renewed
// from, whichever signer issued it and when. A certificate whose lineage cannot be read is
// ErrFormat. A nil list revokes nothing.
func (c *CRL) CheckPerson(cert *x509.Certificate) error {
	since, err := PersonSince(cert)
	if err != nil {
		return err
	}
	if c == nil {
		return nil
	}
	name := cert.Subject.CommonName
	if at, ok := c.People[name]; ok && !since.After(at) {
		return fmt.Errorf("%w: person %s, revoked at %s", ErrRevoked, name, at.UTC().Format(time.RFC3339))
	}
	return nil
}

// LiveNonce reports whether the list has taken nonce and its request has not expired at now.
func (c *CRL) LiveNonce(nonce string, now time.Time) bool {
	if c == nil {
		return false
	}
	expiresAt, ok := c.Nonces[nonce]
	return ok && now.Before(expiresAt)
}

// CheckCaller returns ErrRevoked when the list revokes the caller cert names, and cert was issued
// (its NotBefore) at or before that. A nil list revokes nothing.
func (c *CRL) CheckCaller(cert *x509.Certificate) error {
	if c == nil {
		return nil
	}
	name := cert.Subject.CommonName
	if at, ok := c.Callers[name]; ok && !cert.NotBefore.After(at) {
		return fmt.Errorf("%w: caller %s, revoked at %s", ErrRevoked, name, at.UTC().Format(time.RFC3339))
	}
	return nil
}

// Used reports whether nonce was taken and its request has not yet expired at now. A nil list has
// taken none.
func (c *CRL) Used(nonce string, now time.Time) bool {
	if c == nil {
		return false
	}
	expiresAt, ok := c.Nonces[nonce]
	return ok && now.Before(expiresAt)
}

// Revokes reports whether serial is on the list. A nil list revokes nothing.
func (c *CRL) Revokes(serial string) bool {
	return c != nil && slices.Contains(c.Serials, serial)
}

// CheckChain returns ErrRevoked, naming the serial, when any certificate of chain is on the list.
// A nil list revokes nothing.
func (c *CRL) CheckChain(chain []*x509.Certificate) error {
	for _, cert := range chain {
		if c.Revokes(SerialOf(cert)) {
			return fmt.Errorf("%w: serial %s", ErrRevoked, SerialOf(cert))
		}
	}
	return nil
}

// CheckSeq refuses a list whose Seq is lower than lastSeen, so an attacker
// cannot replay an older list that omits a revocation.
func (c *CRL) CheckSeq(lastSeen uint64) error {
	if c.Seq < lastSeen {
		return fmt.Errorf("%w: seq %d, last seen %d", ErrCRLStale, c.Seq, lastSeen)
	}
	return nil
}

type signedCRL struct {
	CRL       json.RawMessage `json:"crl"`
	Signature []byte          `json:"signature"`
}

// SignCRL returns the list as signed JSON, signed by the revocation key through crypto.Signer
// (naru ADR 0121 item 2). The key must be Ed25519, the only key VerifyCRL takes.
func SignCRL(key crypto.Signer, crl CRL) ([]byte, error) {
	if _, ok := key.Public().(ed25519.PublicKey); !ok {
		return nil, fmt.Errorf("the revocation key is %T, not Ed25519", key.Public())
	}
	if crl.Serials == nil {
		crl.Serials = []string{}
	}
	body, err := json.Marshal(crl)
	if err != nil {
		return nil, fmt.Errorf("marshal revocation list: %w", err)
	}
	sig, err := key.Sign(rand.Reader, body, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("sign revocation list: %w", err)
	}
	return json.Marshal(signedCRL{CRL: body, Signature: sig})
}

// VerifyCRL checks the signature against the revocation key and returns the list.
func VerifyCRL(pub ed25519.PublicKey, data []byte) (*CRL, error) {
	var s signedCRL
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse revocation list: %w", err)
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, s.CRL, s.Signature) {
		return nil, ErrCRLSignature
	}
	var crl CRL
	if err := json.Unmarshal(s.CRL, &crl); err != nil {
		return nil, fmt.Errorf("parse revocation list: %w", err)
	}
	return &crl, nil
}

// ParseRevocationPublic parses the Ed25519 public key (PKIX, PEM) that verifies the revocation list.
func ParseRevocationPublic(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("the revocation public key is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the revocation public key: %w", err)
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the revocation public key is not Ed25519")
	}
	return key, nil
}

// EncodeRevocationPublic is the PKIX PEM of the revocation public key.
func EncodeRevocationPublic(key ed25519.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}
