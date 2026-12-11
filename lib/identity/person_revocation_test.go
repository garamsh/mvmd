package identity_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/identity"
)

func TestAuthenticate_APersonRevokedByNameIsRefusedForEveryCertificateIssuedBeforeTheRevocation(t *testing.T) {
	c := newCA(t)
	for _, role := range []string{"root", "operator", "reader", "automation"} {
		cert, _ := c.issue(t, "alice", 0xab, now.Add(time.Hour), role) // NotBefore now-1h
		chains := [][]*x509.Certificate{{cert, c.cert}}
		_, err := identity.Authenticate(chains, &identity.CRL{People: map[string]time.Time{"alice": now}})
		assert.ErrorIs(t, err, identity.ErrRevoked, "%s issued before the revocation", role)
		_, err = identity.Authenticate(chains, &identity.CRL{People: map[string]time.Time{"alice": cert.NotBefore}})
		assert.ErrorIs(t, err, identity.ErrRevoked, "%s issued at the revocation", role)
		_, err = identity.Authenticate(chains, &identity.CRL{People: map[string]time.Time{"alice": cert.NotBefore.Add(-time.Second)}})
		assert.NoError(t, err, "control: %s issued after the revocation", role)
		_, err = identity.Authenticate(chains, &identity.CRL{Callers: map[string]time.Time{"alice": now}})
		assert.NoError(t, err, "control: a caller's revocation of the name revokes no %s", role)
	}
	for _, role := range []string{"caller", "host", "orch"} {
		cert, _ := c.issue(t, "alice", 0xac, now.Add(time.Hour), role)
		_, err := identity.Authenticate([][]*x509.Certificate{{cert, c.cert}}, &identity.CRL{People: map[string]time.Time{"alice": now}})
		assert.NoError(t, err, "a person's name revokes no %s certificate", role)
	}
}

func TestLiveNonceTakesOnlyANonceNotExpired(t *testing.T) {
	crl := &identity.CRL{Nonces: map[string]time.Time{
		"renew-person:ab:k2": now.Add(time.Hour), "renew-person:ab:k1": now.Add(time.Hour),
		"renew-person:cd:k3": now.Add(-time.Hour), "renew-person:abc:k4": now.Add(time.Hour),
	}}
	assert.True(t, crl.LiveNonce("renew-person:ab:k1", now))
	assert.False(t, crl.LiveNonce("renew-person:cd:k3", now), "an expired nonce is not taken")
	assert.False(t, crl.LiveNonce("renew-person:ab:k9", now))
	assert.False(t, (*identity.CRL)(nil).LiveNonce("renew-person:ab:k1", now))
}

// personCert is a person certificate of c for alice with NotBefore at notBefore and the URIs.
func personCert(t *testing.T, c ca, notBefore time.Time, uris ...*url.URL) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x77), Subject: pkix.Name{CommonName: "alice", OrganizationalUnit: []string{"operator"}},
		NotBefore: notBefore, NotAfter: now.Add(time.Hour), URIs: uris, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestARenewalIsRevokedByNameWithTheLineageItCarriesThoughItWasIssuedAfter(t *testing.T) {
	c := newCA(t)
	began := now.Add(-48 * time.Hour).Truncate(time.Second)
	renewal := personCert(t, c, now.Add(-time.Minute), identity.PersonSinceURI(began))
	got, err := identity.PersonSince(renewal)
	require.NoError(t, err)
	require.True(t, got.Equal(began), "setup: the lineage is read back")
	cutoff := &identity.CRL{People: map[string]time.Time{"alice": now.Add(-time.Hour)}}
	chains := [][]*x509.Certificate{{renewal, c.cert}}
	_, err = identity.Authenticate(chains, cutoff)
	assert.ErrorIs(t, err, identity.ErrRevoked, "issued after the cutoff, of a lineage that began before it")

	fresh := personCert(t, c, now.Add(-time.Minute))
	_, err = identity.Authenticate([][]*x509.Certificate{{fresh, c.cert}}, cutoff)
	assert.NoError(t, err, "control: one without the SAN is its NotBefore, after the cutoff")
	got, err = identity.PersonSince(fresh)
	require.NoError(t, err)
	assert.True(t, got.Equal(fresh.NotBefore))
}

func TestAPersonCertificateWhoseLineageCannotBeReadIsRefused(t *testing.T) {
	c := newCA(t)
	bad, err := url.Parse(identity.PersonSincePrefix + "yesterday")
	require.NoError(t, err)
	for name, cert := range map[string]*x509.Certificate{
		"one that does not parse": personCert(t, c, now.Add(-time.Minute), bad),
		"two":                     personCert(t, c, now.Add(-time.Minute), identity.PersonSinceURI(now.Add(-time.Hour)), identity.PersonSinceURI(now.Add(-2*time.Hour))),
	} {
		_, err := identity.Authenticate([][]*x509.Certificate{{cert, c.cert}}, &identity.CRL{})
		assert.ErrorIs(t, err, identity.ErrFormat, name)
	}
	other, err := url.Parse("urn:example:other")
	require.NoError(t, err)
	_, err = identity.Authenticate([][]*x509.Certificate{{personCert(t, c, now.Add(-time.Minute), identity.PersonSinceURI(now.Add(-time.Hour)), other), c.cert}}, &identity.CRL{})
	assert.NoError(t, err, "control: one person-since name beside another URI")
}

func TestKeyThumbprintIsTheKeysAndNoOther(t *testing.T) {
	c := newCA(t)
	a, ak := c.issue(t, "a", 1, now.Add(time.Hour))
	_, bk := c.issue(t, "b", 2, now.Add(time.Hour))
	ta, err := identity.KeyThumbprint(a.PublicKey)
	require.NoError(t, err)
	tak, err := identity.KeyThumbprint(&ak.PublicKey)
	require.NoError(t, err)
	tb, err := identity.KeyThumbprint(&bk.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, ta, tak)
	assert.NotEqual(t, ta, tb)
	sum := sha256.Sum256(a.RawSubjectPublicKeyInfo)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), ta, "the digest of the certificate's own SubjectPublicKeyInfo")
	assert.NotContains(t, ta, ":", "it is safe inside a nonce")
	assert.Len(t, ta, 43)
}

func TestPersonRenewalConflictsAreTheCertificatesRenewedForMoreThanOneLiveKey(t *testing.T) {
	crl := &identity.CRL{Nonces: map[string]time.Time{
		identity.PersonRenewalNonce("ab", "k2"): now.Add(time.Hour),
		identity.PersonRenewalNonce("ab", "k1"): now.Add(time.Hour),
		identity.PersonRenewalNonce("cd", "k3"): now.Add(time.Hour),
		identity.PersonRenewalNonce("ef", "k4"): now.Add(time.Hour),
		identity.PersonRenewalNonce("ef", "k5"): now.Add(-time.Hour),
		"renew-caller:ab:k6":                    now.Add(time.Hour),
	}}
	assert.Equal(t, map[string][]string{"ab": {"k1", "k2"}}, crl.PersonRenewalConflicts(now),
		"one renewal is no conflict, nor is one whose second key's window has passed, nor another kind of nonce")
	assert.Equal(t, "renew-person:ab:k1", identity.PersonRenewalNonce("ab", "k1"))
	assert.Empty(t, (*identity.CRL)(nil).PersonRenewalConflicts(now))
}
