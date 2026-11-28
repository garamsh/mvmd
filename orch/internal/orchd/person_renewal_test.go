package orchd_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/identity"
	"github.com/garamsh/naru/orch/internal/orchtest"
)

// personRenewal is id's renewal for key.
func personRenewal(t *testing.T, id orchtest.Identity, key crypto.Signer) []byte {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: id.Cert.Subject.CommonName}}, key)
	require.NoError(t, err)
	return signedBy(t, id, identity.ActionRenewPerson, identity.PersonRenewal{CSR: csr})
}

func freshKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

func TestOrchPassesOnAPersonsRenewalOnlyWhenTheCertificateItConnectsWithSignedIt(t *testing.T) {
	o := startOne(t, orchtest.Options{})
	rita := o.c.CA.Issue(t, "rita", identity.RoleReader)
	ritaAgain := o.c.CA.Issue(t, "rita", identity.RoleReader)
	reader := o.c.Client(t, 0, &rita)
	key := freshKey(t)

	issued, err := reader.RenewPerson(t.Context(), personRenewal(t, rita, key))
	require.NoError(t, err, "control: rita's own renewal")
	cert, err := x509.ParseCertificate(issued.Certificate)
	require.NoError(t, err)
	assert.Equal(t, "rita", cert.Subject.CommonName)
	assert.True(t, cert.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey), "for the new key")

	for name, signed := range map[string][]byte{
		"another person's renewal":              personRenewal(t, o.operator, freshKey(t)),
		"a renewal another certificate signed":  personRenewal(t, ritaAgain, freshKey(t)),
		"a host's renewal, passed on as rita's": signedBy(t, rita, identity.ActionRenewHost, struct{}{}),
	} {
		_, err := reader.RenewPerson(t.Context(), signed)
		require.Equal(t, http.StatusForbidden, status(err), "%s: %v", name, err)
		assert.Contains(t, body(t, err), "orch passes on only a request of the client's own", "%s: orch refuses it, not the signer", name)
	}

	o.c.Signer.FailRenew(fmt.Errorf("%w: renew from then", identity.ErrPersonNotDue))
	_, err = reader.RenewPerson(t.Context(), personRenewal(t, rita, freshKey(t)))
	assert.Equal(t, http.StatusConflict, status(err), "a renewal before its window: %v", err)
	assert.Contains(t, body(t, err), identity.ErrPersonNotDue.Error())
	o.c.Signer.FailRenew(nil)

	host := o.c.CA.Issue(t, "host-a", identity.RoleHost)
	_, err = o.c.Client(t, 0, &host).RenewPerson(t.Context(), personRenewal(t, host, freshKey(t)))
	assert.Equal(t, http.StatusForbidden, status(err), "a host renews as no person")
}
