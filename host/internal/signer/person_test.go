package signer_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/host/internal/signer"
	"github.com/garamsh/naru/lib/identity"
)

func (r *renewalEnv) renewPerson(p person, key *ecdsa.PrivateKey) (int, []byte) {
	return r.do(http.MethodPost, "/v1/person-renew", r.signedAt(p, identity.ActionRenewPerson, identity.PersonRenewal{CSR: csrFor(r.t, key)}))
}

// renewedPerson is p renewed for key, which must succeed.
func (r *renewalEnv) renewedPerson(p person, key *ecdsa.PrivateKey) person {
	r.t.Helper()
	status, body := r.renewPerson(p, key)
	require.Equal(r.t, http.StatusOK, status, string(body))
	var issued identity.Issued
	require.NoError(r.t, json.Unmarshal(body, &issued))
	return person{key: key, cert: parseCert(r.t, issued.Certificate)}
}

func (r *renewalEnv) revokePerson(by person, name string) (int, []byte) {
	return r.do(http.MethodPost, "/v1/revoke-person", r.signedAt(by, identity.ActionRevokePerson, identity.PersonRevokeRequest{Name: name}))
}

// issueAt has root issue a certificate of role for a fresh key at the env's clock.
func (r *renewalEnv) issueAt(role identity.Role, name string) person {
	r.t.Helper()
	key := newKey(r.t)
	status, body := r.do(http.MethodPost, "/v1/operator", r.signedAt(r.rootID, identity.ActionIssueOperator,
		identity.IssueRequest{Name: name, Role: role, CSR: csrFor(r.t, key)}))
	require.Equal(r.t, http.StatusOK, status, string(body))
	var issued identity.Issued
	require.NoError(r.t, json.Unmarshal(body, &issued))
	return person{key: key, cert: parseCert(r.t, issued.Certificate)}
}

// accepted reports whether the signer takes a signed request of p: a revocation of a serial no
// certificate has, which changes nothing but needs a valid root or operator.
func (r *renewalEnv) accepted(p person) bool {
	r.t.Helper()
	status, _ := r.do(http.MethodPost, "/v1/revoke-person", r.signedAt(p, identity.ActionRevokePerson, identity.PersonRevokeRequest{Name: "nobody"}))
	return status == http.StatusOK
}

func TestAPersonRenewsInItsLastNinetyDaysForANewKeyAndTheRenewalRevokesTheOldCertificate(t *testing.T) {
	r := newRenewalEnv(t)
	op := r.operator
	reader := r.issue(identity.RoleReader, "rita")

	status, body := r.renewPerson(op, newKey(t))
	assert.Equal(t, http.StatusConflict, status, "a year left is not due: %s", body)

	r.at(op.cert.NotAfter.Add(-identity.PersonRenewWindow).Add(time.Hour))
	status, _ = r.renewPerson(op, op.key)
	assert.Equal(t, http.StatusBadRequest, status, "the current key")

	got := r.renewedPerson(op, newKey(t))
	assert.Equal(t, op.cert.Subject.CommonName, got.cert.Subject.CommonName, "control: due, signed by the person, for a new key")
	assert.Equal(t, identity.RoleOperator, roleOf(t, got.cert))
	require.Len(t, op.cert.URIs, 1, "root's issue writes the lineage itself")
	assert.Equal(t, identity.PersonSinceURI(op.cert.NotBefore).String(), op.cert.URIs[0].String(), "begun at its NotBefore")
	assert.Equal(t, op.cert.URIs[0].String(), got.cert.URIs[0].String(), "and the renewal copies it exactly")
	assert.True(t, got.cert.NotAfter.After(op.cert.NotAfter))
	assert.True(t, r.revoked(identity.SerialOf(op.cert)), "the renewal revokes the certificate it renewed")
	assert.False(t, r.revoked(identity.SerialOf(got.cert)))
	assert.True(t, r.accepted(got), "the renewed certificate is the person's")
	assert.False(t, r.accepted(op), "and the old one is no longer")

	rita := r.renewedPerson(reader, newKey(t))
	assert.Equal(t, identity.RoleReader, roleOf(t, rita.cert), "every person role renews as itself")
}

func TestACallerRenewsNothingAsAPerson(t *testing.T) {
	r := newRenewalEnv(t)
	caller := r.issuedCaller(r.rootID, "ci", 30, nil) // the operator authority's, and in its last ninety days
	status, body := r.renewPerson(caller, newKey(t))
	assert.Equal(t, http.StatusForbidden, status, "a caller renews through its own parent, as a caller: %s", body)
}

func TestAStolenOldPersonFileRenewsNothingOnceTheHolderRenewed(t *testing.T) {
	r := newRenewalEnv(t)
	op := r.operator
	r.at(op.cert.NotAfter.Add(-identity.PersonRenewWindow).Add(time.Hour))
	r.renewedPerson(op, newKey(t))

	status, _ := r.renewPerson(op, newKey(t))
	assert.Equal(t, http.StatusForbidden, status, "the thief's key is not the one the renewal was for")
	assert.False(t, r.accepted(op), "nor does the old file sign anything else")
}

func TestAPersonWhoseAnswerWasLostAsksAgainForTheSameKey(t *testing.T) {
	r := newRenewalEnv(t)
	op := r.operator
	r.at(op.cert.NotAfter.Add(-identity.PersonRenewWindow).Add(time.Hour))
	key := newKey(t)
	lost := r.renewedPerson(op, key) // the answer never reached the person

	again := r.renewedPerson(op, key)
	assert.True(t, again.cert.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey), "issued again for the key the renewal was for")
	assert.NotEqual(t, identity.SerialOf(lost.cert), identity.SerialOf(again.cert))
	assert.True(t, r.accepted(again))
	status, _ := r.renewPerson(op, newKey(t))
	assert.Equal(t, http.StatusForbidden, status, "control: another key is refused")

	status, body := r.revokePerson(r.rootID, op.cert.Subject.CommonName)
	require.Equal(t, http.StatusOK, status, string(body))
	status, _ = r.renewPerson(op, key)
	assert.Equal(t, http.StatusForbidden, status, "a person revoked by name asks in vain")
}

func TestACertificateRevokedOtherwiseRenewsNothing(t *testing.T) {
	r := newRenewalEnv(t)
	op := r.operator
	r.at(op.cert.NotAfter.Add(-identity.PersonRenewWindow).Add(time.Hour))
	status, body := r.do(http.MethodPost, "/v1/revoke", r.signedAt(r.rootID, identity.ActionRevoke, identity.RevokeRequest{Serial: identity.SerialOf(op.cert)}))
	require.Equal(t, http.StatusOK, status, string(body))
	status, _ = r.renewPerson(op, newKey(t))
	assert.Equal(t, http.StatusForbidden, status, "a revoked serial that no renewal spent")
}

func TestAPersonRevokedByNameIsRefusedForEveryCertificateIssuedUntilThenAndOnlyRootRevokesRoot(t *testing.T) {
	r := newRenewalEnv(t)
	bob := r.issue(identity.RoleOperator, "carol")
	require.True(t, r.accepted(bob), "setup")

	status, body := r.revokePerson(r.operator, "carol")
	require.Equal(t, http.StatusOK, status, string(body))
	var got identity.PersonRevocation
	require.NoError(t, json.Unmarshal(body, &got))
	assert.Equal(t, "carol", got.Name)
	assert.False(t, r.accepted(bob), "every certificate of the name issued until then")
	assert.True(t, r.accepted(r.operator), "control: another person")

	r.at(r.clock.now().Add(2 * time.Minute))
	again := r.issueAt(identity.RoleOperator, "carol")
	assert.True(t, r.accepted(again), "a certificate issued after the revocation is valid")

	status, _ = r.revokePerson(r.operator, "root")
	assert.Equal(t, http.StatusForbidden, status, "an operator does not revoke root")
	reader := r.issueAt(identity.RoleReader, "rita")
	status, _ = r.revokePerson(reader, "carol")
	assert.Equal(t, http.StatusForbidden, status, "nor does a reader revoke anyone")
}

func TestARevocationByNameRacingARenewalIssuesNothing(t *testing.T) {
	r := newRenewalEnv(t)
	op := r.operator
	r.at(op.cert.NotAfter.Add(-identity.PersonRenewWindow).Add(time.Hour))
	revoked := false
	defer signer.SetRenewHook(func() {
		if revoked {
			return
		}
		revoked = true
		status, body := r.revokePerson(r.rootID, op.cert.Subject.CommonName)
		require.Equal(t, http.StatusOK, status, string(body))
	})()
	status, _ := r.renewPerson(op, newKey(t))
	assert.Equal(t, http.StatusForbidden, status, "the revocation that landed first ends the renewal")
	require.True(t, revoked, "setup: the revocation ran between the verification and the issue")
}

func TestARevocationByNameReachesEverySignerTheListReaches(t *testing.T) {
	a := newEnv(t)
	bob := a.issue(identity.RoleOperator, "bob")
	b := replica(t, a)
	_, err := a.s.RevokePerson(a.signed(a.rootID, identity.ActionRevokePerson, identity.PersonRevokeRequest{Name: "bob"}))
	require.NoError(t, err)
	require.NoError(t, admit(t, a, b, bob), "control: before a sync B does not know")
	syncAll(t, a.s, b)
	require.ErrorIs(t, admit(t, a, b, bob), identity.ErrRevoked)
}

// replicaAt is replica on c's time, logging to log when one is given.
func replicaAt(t *testing.T, e *env, c *clock, log ...*slog.Logger) *signer.Signer {
	t.Helper()
	bundle, err := e.s.Bundle(e.signed(e.rootID, identity.ActionBundle, struct{}{}))
	require.NoError(t, err)
	sum := sha256.Sum256(bundle)
	authz := e.signed(e.rootID, identity.ActionRestore, identity.RestoreRequest{BundleSHA256: hex.EncodeToString(sum[:])})
	opts := signer.Options{Dir: privateDir(t, t.TempDir()), Log: quiet, Now: c.now}
	if len(log) > 0 {
		opts.Log = log[0]
	}
	s, err := signer.Open(opts)
	require.NoError(t, err)
	require.NoError(t, s.Restore(identity.RestoreBody{Bundle: bundle, Authorisation: authz, RecoveryKey: e.recoveryFile, PassphraseFile: e.passFile}))
	return s
}

func TestAReissuedRootRevokesARootRenewalAnotherSignerIssued(t *testing.T) {
	r := newRenewalEnv(t)
	a, b := r.s, replicaAt(t, r.env, r.clock)
	r.at(r.rootID.cert.NotAfter.Add(-identity.PersonRenewWindow).Add(time.Hour))
	renewed := r.renewedPerson(r.rootID, newKey(t)) // at A, which B's issued list does not name
	syncAll(t, a, b)
	signs := func() error {
		_, err := b.RevokePerson(r.signedAt(renewed, identity.ActionRevokePerson, identity.PersonRevokeRequest{Name: "nobody"}))
		return err
	}
	require.NoError(t, signs(), "control: B takes the renewal")

	r.at(r.clock.now().Add(2 * time.Minute))
	syncAll(t, a, b) // as orch's sync does meanwhile
	key := newKey(t)
	issued, err := b.ReissueRoot(reissueRequest(t, r.recovery.Ed25519, csrFor(t, key), freshNonce(t), r.clock.now().Add(time.Minute)))
	require.NoError(t, err)
	assert.ErrorIs(t, signs(), identity.ErrRevoked, "the reissue revokes every root certificate issued before it, by name")
	fresh := person{key: key, cert: parseCert(t, issued.Certificate)}
	_, err = b.RevokePerson(r.signedAt(fresh, identity.ActionRevokePerson, identity.PersonRevokeRequest{Name: "nobody"}))
	assert.NoError(t, err, "and not the root it issued")
	syncAll(t, a, b)
	_, err = a.RevokePerson(r.signedAt(renewed, identity.ActionRevokePerson, identity.PersonRevokeRequest{Name: "nobody"}))
	assert.ErrorIs(t, err, identity.ErrRevoked, "nor at A once the list reaches it")
}

func TestAListMergedInKeepsTheNameEntriesOfTheListItMeets(t *testing.T) {
	e := newEnv(t)
	x, y := e.s, replica(t, e)
	revoke := func(s *signer.Signer, name string) {
		_, err := s.RevokePerson(e.signed(e.rootID, identity.ActionRevokePerson, identity.PersonRevokeRequest{Name: name}))
		require.NoError(t, err)
	}
	dave := e.issue(identity.RoleOperator, "dave")
	revoke(x, "dave")
	revoke(y, "carol")
	revoke(y, "erin")
	_, seqX := serialsOf(t, e, x)
	_, seqY := serialsOf(t, e, y)
	require.Greater(t, seqY, seqX, "setup: Y's list is the higher one, and lacks X's name")

	pushList(t, x, y)
	_, err := x.RevokePerson(e.signed(dave, identity.ActionRevokePerson, identity.PersonRevokeRequest{Name: "nobody"}))
	assert.ErrorIs(t, err, identity.ErrRevoked, "X keeps the name it revoked")
}

func TestAReissueOfRootUnderALaterRevocationOfRootByNameIsRefusedUntilItHasPassed(t *testing.T) {
	r := newRenewalEnv(t)
	start := r.clock.now()
	r.at(start.Add(10 * time.Minute)) // a revocation the clock of another signer put later
	status, body := r.revokePerson(r.rootID, "root")
	require.Equal(t, http.StatusOK, status, string(body))
	var revoked identity.PersonRevocation
	require.NoError(t, json.Unmarshal(body, &revoked))
	r.at(start)
	reissue := func() (int, []byte, person) {
		key := newKey(t)
		status, body := r.do(http.MethodPost, "/v1/reissue-root", reissueRequest(t, r.recovery.Ed25519, csrFor(t, key), freshNonce(t), r.clock.now().Add(time.Minute)))
		p := person{key: key}
		if status == http.StatusOK {
			var issued identity.Issued
			require.NoError(t, json.Unmarshal(body, &issued))
			p.cert = parseCert(t, issued.Certificate)
		}
		return status, body, p
	}
	status, body, _ = reissue()
	assert.Equal(t, http.StatusConflict, status, "the root it would issue is revoked at once: %s", body)
	assert.Contains(t, string(body), revoked.RevokedAt.UTC().Format(time.RFC3339), "and the answer names until when")

	data, err := r.s.CRL()
	require.NoError(t, err)
	crl, err := identity.VerifyCRL(ed25519.PublicKey(r.authorities().RevocationKey), data)
	require.NoError(t, err)
	assert.True(t, crl.People["root"].Equal(revoked.RevokedAt), "the later entry stands")

	r.at(start.Add(12 * time.Minute))
	status, body, fresh := reissue()
	require.Equal(t, http.StatusOK, status, "control: once the entry has passed: %s", body)
	assert.True(t, r.accepted(fresh), "and the root it issues is valid")
}

func TestARevocationOfARenewalBySerialHoldsOnceTheRetryWindowHasPassed(t *testing.T) {
	r := newRenewalEnv(t)
	op := r.operator
	r.at(op.cert.NotAfter.Add(-identity.PersonRenewWindow).Add(time.Hour))
	key := newKey(t)
	got := r.renewedPerson(op, key)
	status, body := r.do(http.MethodPost, "/v1/revoke", r.signedAt(r.rootID, identity.ActionRevoke, identity.RevokeRequest{Serial: identity.SerialOf(got.cert)}))
	require.Equal(t, http.StatusOK, status, string(body))
	require.False(t, r.accepted(got), "setup: root revoked the renewed certificate by serial")

	r.at(r.clock.now().Add(23 * time.Hour))
	assert.True(t, r.accepted(r.renewedPerson(op, key)), "control: within the window a lost answer is asked for again")
	r.at(r.clock.now().Add(2 * time.Hour))
	status, _ = r.renewPerson(op, key)
	assert.Equal(t, http.StatusForbidden, status, "after it the old certificate's revocation refuses the retry")
}

func TestARenewalAnotherSignerIssuedAfterARevocationByNameIsRevokedWithItsLineage(t *testing.T) {
	r := newRenewalEnv(t)
	a, b := r.s, replicaAt(t, r.env, r.clock)
	op := r.operator
	r.at(op.cert.NotAfter.Add(-identity.PersonRenewWindow).Add(time.Hour))
	syncAll(t, a, b)
	status, body := r.revokePerson(r.rootID, op.cert.Subject.CommonName)
	require.Equal(t, http.StatusOK, status, string(body))
	r.at(r.clock.now().Add(5 * time.Second)) // orch's sync has not yet carried the entry to B
	key := newKey(t)
	issued, err := b.RenewPerson(r.signedAt(op, identity.ActionRenewPerson, identity.PersonRenewal{CSR: csrFor(t, key)}))
	require.NoError(t, err, "setup: B has not had the revocation")
	renewed := parseCert(t, issued.Certificate)
	require.True(t, renewed.NotBefore.After(op.cert.NotBefore), "setup: issued after the cutoff")
	since, err := identity.PersonSince(renewed)
	require.NoError(t, err)
	assert.True(t, since.Equal(op.cert.NotBefore), "the renewal carries the lineage of the certificate it renews")
	syncAll(t, a, b)
	for name, sg := range map[string]*signer.Signer{"A": a, "B": b} {
		_, err = sg.RevokePerson(r.signedAt(person{key: key, cert: renewed}, identity.ActionRevokePerson, identity.PersonRevokeRequest{Name: "nobody"}))
		assert.ErrorIs(t, err, identity.ErrRevoked, "%s refuses the renewal B issued after the cutoff", name)
	}
	r.at(r.clock.now().Add(2 * time.Minute))
	fresh := r.issueAt(identity.RoleOperator, op.cert.Subject.CommonName)
	assert.True(t, r.accepted(fresh), "control: root's issue after the revocation begins a lineage of its own")
}

func TestTwoRenewalsOfOneCertificateAtTwoSignersAreLoggedAndEachHolderAsksAgainForItsOwnKey(t *testing.T) {
	r := newRenewalEnv(t)
	var logged bytes.Buffer
	a, b := r.s, replicaAt(t, r.env, r.clock, slog.New(slog.NewTextHandler(&logged, nil)))
	op := r.operator
	r.at(op.cert.NotAfter.Add(-identity.PersonRenewWindow).Add(time.Hour))
	syncAll(t, a, b)
	renewAt := func(s *signer.Signer, key *ecdsa.PrivateKey) error {
		_, err := s.RenewPerson(r.signedAt(op, identity.ActionRenewPerson, identity.PersonRenewal{CSR: csrFor(t, key)}))
		return err
	}
	k1, k2 := newKey(t), newKey(t)
	require.NoError(t, renewAt(a, k1))
	require.NoError(t, renewAt(b, k2), "setup: B has not had A's list")
	require.NotContains(t, logged.String(), "renewed for two keys", "control: one renewal at B alone")
	syncAll(t, a, b)
	assert.Contains(t, logged.String(), "renewed for two keys", "the merge shows a copy of the file in another hand")
	for range 10 {
		assert.NoError(t, renewAt(a, k1), "the holder's retry for its own key")
	}
	status, _ := r.renewPerson(op, newKey(t))
	assert.Equal(t, http.StatusForbidden, status, "and a third key is refused")
}
