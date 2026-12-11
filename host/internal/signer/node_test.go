package signer_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/host/internal/signer"
	"github.com/garamsh/mvmd/lib/identity"
)

// nodeEnv is a signer whose own Node it issues a host certificate, on c's time, served by the
// env's HTTP server as the one signer the process runs.
type nodeEnv struct {
	*env
	c    *clock
	s    *signer.Signer
	node signer.NodeOptions
}

func newNodeEnv(t *testing.T) *nodeEnv {
	t.Helper()
	e := newEnv(t)
	n := &nodeEnv{env: e, c: &clock{}, node: signer.NodeOptions{ID: "control-1", Names: []string{"192.0.2.10", "control-1.example"}, Dir: filepath.Join(t.TempDir(), "node")}}
	n.reopen()
	return n
}

// reopen opens the signer again, as a restart does, and serves it.
func (n *nodeEnv) reopen() {
	n.t.Helper()
	node := n.node
	s, err := signer.Open(signer.Options{Dir: n.dir, Log: quiet, Now: n.c.now, Node: &node})
	require.NoError(n.t, err)
	n.s = s
	srv := httptest.NewServer(s.Handler())
	n.t.Cleanup(srv.Close)
	n.srv = srv
}

// cert is the Node's certificate as its directory holds it.
func (n *nodeEnv) cert() *x509.Certificate {
	n.t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(n.node.Dir, "tls.crt"), filepath.Join(n.node.Dir, "tls.key"))
	require.NoError(n.t, err, "the files are a pair")
	return parseCert(n.t, pair.Certificate[0])
}

// renew runs the check and requires that it issued a certificate or not, as issued says.
func (n *nodeEnv) renew(issued bool, why string) {
	n.t.Helper()
	got, err := n.s.RenewNode()
	require.NoError(n.t, err)
	require.Equal(n.t, issued, got, why)
}

// revoked reports whether the signer's list revokes serial.
func (n *nodeEnv) revoked(serial string) bool {
	n.t.Helper()
	signed, err := n.s.CRL()
	require.NoError(n.t, err)
	crl, err := identity.VerifyCRL(n.authorities().RevocationKey, signed)
	require.NoError(n.t, err)
	return crl.Revokes(serial)
}

// held is what lookup-host answers at the Node's signer for its host ID.
func (n *nodeEnv) held() identity.HostSerials {
	n.t.Helper()
	got, err := n.s.LookupHost(signedAt(n.t, n.rootID, n.c, identity.ActionLookupHost, identity.HostSerialsRequest{HostID: n.node.ID}))
	require.NoError(n.t, err)
	return got
}

// pairGone reports whether the Node's certificate and key are both gone from its directory.
func (n *nodeEnv) pairGone() bool {
	for _, name := range []string{"tls.crt", "tls.key"} {
		if _, err := os.Stat(filepath.Join(n.node.Dir, name)); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	return info.Mode().Perm()
}

func TestTheSignerIssuesItsOwnNodeAHostCertificateForItsNamesAndThePoolOfItsAPIsClients(t *testing.T) {
	n := newNodeEnv(t)
	require.NoError(t, os.MkdirAll(n.node.Dir, 0o755))
	n.renew(true, "a Node with no certificate is issued one")

	c := n.cert()
	assert.Equal(t, "control-1", c.Subject.CommonName)
	assert.Equal(t, identity.RoleHost, roleOf(t, c))
	assert.ElementsMatch(t, []string{"control-1", "control-1.example"}, c.DNSNames)
	assert.ElementsMatch(t, []string{"192.0.2.10", "127.0.0.1"}, ips(c))
	auth := n.authorities()
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		_, err := c.Verify(x509.VerifyOptions{Roots: poolOf(t, auth.Host), KeyUsages: []x509.ExtKeyUsage{usage}, DNSName: "192.0.2.10"})
		assert.NoError(t, err, "the host authority signed it for %v", usage)
	}
	assert.Equal(t, os.FileMode(0o700), mode(t, n.node.Dir), "a directory made before is made the signer's user's alone")
	assert.Equal(t, os.FileMode(0o600), mode(t, filepath.Join(n.node.Dir, "tls.key")))

	data := mustRead(t, filepath.Join(n.node.Dir, "client-ca.crt"))
	var pool [][]byte
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		pool = append(pool, block.Bytes)
	}
	assert.Equal(t, [][]byte{auth.Operator, auth.Orch}, pool, "the APIs' clients are the people and orch")

	held := n.held()
	require.Len(t, held.Serials, 1)
	assert.Equal(t, identity.SerialOf(c), held.Serials[0].Serial, "lookup-host at the Node's own signer names it")

	n.renew(false, "a certificate that is not due stands")
	assert.Equal(t, c.Raw, n.cert().Raw)
	n.renew(false, "and so on a second check")
}

func TestTheSignersOwnNodeIsIssuedAgainInItsLastNinetyDaysAndTheOldSerialIsRevoked(t *testing.T) {
	n := newNodeEnv(t)
	n.renew(true, "first")
	old := n.cert()
	n.c.advance(time.Until(old.NotAfter.Add(-identity.HostRenewWindow)) - time.Hour)
	n.renew(false, "more than 90 days remain")

	n.c.advance(2 * time.Hour)
	n.renew(true, "within the last 90 days")
	fresh := n.cert()
	assert.NotEqual(t, old.SerialNumber, fresh.SerialNumber)
	assert.NotEqual(t, old.RawSubjectPublicKeyInfo, fresh.RawSubjectPublicKeyInfo, "for a new key")
	assert.True(t, n.revoked(identity.SerialOf(old)), "the old serial is revoked")
	assert.False(t, n.revoked(identity.SerialOf(fresh)))
}

func TestTheSignersOwnNodeIsIssuedAgainWhenItsCertificateCannotStand(t *testing.T) {
	for name, breakIt := range map[string]func(n *nodeEnv){
		"other names": func(n *nodeEnv) {
			n.node.Names = []string{"192.0.2.11"}
			n.reopen()
		},
		"no key": func(n *nodeEnv) {
			require.NoError(n.t, os.Remove(filepath.Join(n.node.Dir, "tls.key")))
		},
		"another authority's": func(n *nodeEnv) {
			foreign := otherNode(n.t, newEnv(n.t))
			require.NoError(n.t, os.WriteFile(filepath.Join(n.node.Dir, "tls.crt"), foreign.cert, 0o600))
			require.NoError(n.t, os.WriteFile(filepath.Join(n.node.Dir, "tls.key"), foreign.key, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNodeEnv(t)
			n.renew(true, "first")
			before := mustRead(t, filepath.Join(n.node.Dir, "tls.crt"))
			oldSerial := identity.SerialOf(n.cert())
			breakIt(n)
			stale, _ := pem.Decode(mustRead(t, filepath.Join(n.node.Dir, "tls.crt")))
			n.renew(true, "a certificate that cannot stand is replaced")
			fresh := n.cert()
			assert.NotEqual(t, before, mustRead(t, filepath.Join(n.node.Dir, "tls.crt")))
			assert.Contains(t, ips(fresh), n.node.Names[0], "for the names the signer is given now")
			assert.True(t, n.revoked(oldSerial), "the certificate the record named is revoked")
			if name == "another authority's" {
				assert.False(t, n.revoked(identity.SerialOf(parseCert(t, stale.Bytes))), "a certificate the host authority did not sign is not put on the list")
			}
		})
	}
}

func TestARevocationOfTheSignersOwnNodeEndsItUntilRootAuthorisesTheNodeAgain(t *testing.T) {
	for name, revoke := range map[string]func(n *nodeEnv, serial string){
		"revoke-host": func(n *nodeEnv, _ string) {
			_, err := n.s.RevokeHost(signedAt(n.t, n.rootID, n.c, identity.ActionRevokeHost, identity.HostSerialsRequest{HostID: "control-1"}))
			require.NoError(n.t, err)
		},
		"revoke by serial": func(n *nodeEnv, serial string) {
			_, err := n.s.Revoke(signedAt(n.t, n.rootID, n.c, identity.ActionRevoke, identity.RevokeRequest{Serial: serial}))
			require.NoError(n.t, err)
		},
		"a peer's list": func(n *nodeEnv, serial string) {
			peer := openAt(n.t, n.dir) // another process on the directory: its list is a peer's to this signer
			list, err := peer.Revoke(n.signed(n.rootID, identity.ActionRevoke, identity.RevokeRequest{Serial: serial}))
			require.NoError(n.t, err)
			_, err = n.s.PushCRL(list)
			require.NoError(n.t, err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNodeEnv(t)
			n.renew(true, "first")
			serial := identity.SerialOf(n.cert())
			revoke(n, serial)

			assert.True(t, n.revoked(serial))
			assert.True(t, n.pairGone(), "the revoked pair is removed at once, so neither API serves it")
			n.renew(false, "no certificate is issued after the revocation")
			assert.True(t, n.pairGone())
			held := n.held()
			require.Len(t, held.Serials, 1)
			assert.True(t, held.Serials[0].Revoked, "lookup-host reports the Node's serial revoked")
			n.c.advance(400 * 24 * time.Hour)
			n.reopen()
			n.renew(false, "nor after a restart, or past the certificate's end, while the directory stands")
			assert.True(t, n.pairGone())
		})
	}
}

func TestARetireOrARenewalUnderTheNodesHostIDLeavesTheNodesCertificate(t *testing.T) {
	n := newNodeEnv(t)
	op := n.issue(identity.RoleOperator, "alice")
	hostKey := newKey(t)
	var req identity.HostRequest
	require.NoError(t, json.Unmarshal(n.hostRequest(op, "control-1", hostKey, time.Now().Add(time.Hour)), &req))
	issued, err := n.s.IssueHost(req)
	require.NoError(t, err)
	other := person{key: hostKey, cert: parseCert(t, issued.Certificate)}
	n.renew(true, "first")
	nodeSerial := identity.SerialOf(n.cert())

	status, body := n.retire(op, "control-1", issued.Serial)
	require.Equal(t, http.StatusOK, status, string(body))
	assert.False(t, n.revoked(nodeSerial), "a retire that keeps another serial of the host ID leaves the Node's")

	n.c.advance(time.Until(other.cert.NotAfter.Add(-identity.HostRenewWindow)) + time.Hour)
	_, err = n.s.RenewHost(signedAt(t, other, n.c, identity.ActionRenewHost, identity.HostRenewal{CSR: csrFor(t, hostKey)}))
	require.NoError(t, err)
	assert.False(t, n.revoked(nodeSerial), "nor does a renewal of the other certificate")
	assert.False(t, n.pairGone())
}

func TestTheNodesCertificateNamesNoOtherHostsID(t *testing.T) {
	n := newNodeEnv(t)
	n.hostCert("host-7")
	n.node.Names = []string{"192.0.2.10", "host-7"}
	n.reopen()
	_, err := n.s.RenewNode()
	assert.ErrorIs(t, err, signer.ErrNodeName)
	assert.NoFileExists(t, filepath.Join(n.node.Dir, "tls.crt"), "nothing is issued")
}

func TestTheSerialTheNodesFilesHoldIsRevokedThoughTheRecordNoLongerNamesIt(t *testing.T) {
	n := newNodeEnv(t)
	n.renew(true, "first")
	old := identity.SerialOf(n.cert())
	require.NoError(t, os.Remove(filepath.Join(n.dir, "node.json")))
	n.node.Names = append(n.node.Names, "192.0.2.99")
	n.reopen()
	n.renew(true, "other names are due")
	assert.True(t, n.revoked(old), "a certificate the record lost is not left valid beside the new one")
}

func TestOnlyTheNodesOwnSignerHoldsTheNodesSerial(t *testing.T) {
	n := newNodeEnv(t)
	n.renew(true, "first")
	other := replica(t, n.env)
	_, err := other.LookupHost(n.signed(n.rootID, identity.ActionLookupHost, identity.HostSerialsRequest{HostID: "control-1"}))
	assert.ErrorIs(t, err, signer.ErrUnknownHost, "another signer holds no serial of the Node: revoke-host goes to the Node's own")
	_, err = n.s.LookupHost(n.signed(n.rootID, identity.ActionLookupHost, identity.HostSerialsRequest{HostID: "host-7"}))
	assert.ErrorIs(t, err, signer.ErrUnknownHost, "the Node's own signer answers the Node's serial for the Node's host ID alone")
}

func TestARefusedCommitLeavesTheNodesFilesAndAFailedWriteIsIssuedAgain(t *testing.T) {
	n := newNodeEnv(t)
	n.renew(true, "first")
	certPath := filepath.Join(n.node.Dir, "tls.crt")
	before, beforeKey := mustRead(t, certPath), mustRead(t, filepath.Join(n.node.Dir, "tls.key"))
	oldSerial := identity.SerialOf(n.cert())
	n.c.advance(time.Until(n.cert().NotAfter.Add(-identity.HostRenewWindow)) + time.Hour)

	restore := signer.SetStageHook(func(string) error { return errors.New("the disk is full") })
	_, err := n.s.RenewNode()
	restore()
	require.Error(t, err)
	assert.Equal(t, before, mustRead(t, certPath), "a refused commit writes no file")
	assert.Equal(t, beforeKey, mustRead(t, filepath.Join(n.node.Dir, "tls.key")))
	assert.False(t, n.revoked(oldSerial))

	require.NoError(t, os.Remove(certPath))
	require.NoError(t, os.Mkdir(certPath, 0o700)) // the certificate cannot be written
	_, err = n.s.RenewNode()
	require.Error(t, err)
	assert.True(t, n.revoked(oldSerial), "the commit came first: the old serial is revoked")
	held := n.held()
	require.Len(t, held.Serials, 1)
	unwritten := held.Serials[0].Serial
	assert.NotEqual(t, oldSerial, unwritten, "and the new one is recorded")

	require.NoError(t, os.Remove(certPath))
	n.renew(true, "the next check issues again")
	assert.True(t, n.revoked(unwritten), "and revokes the serial no file held")
}

func TestTheSignersNodePoolFollowsARe_SigningOfTheAuthorities(t *testing.T) {
	n := newNodeEnv(t)
	untilAuthoritiesDue(t, n.s, n.c)
	n.renew(true, "the Node's certificate is new")
	names, err := n.s.RenewAuthorities()
	require.NoError(t, err)
	require.NotEmpty(t, names)
	n.renew(false, "the Node's certificate is not due")

	served, err := n.s.Authorities()
	require.NoError(t, err)
	block, _ := pem.Decode(mustRead(t, filepath.Join(n.node.Dir, "client-ca.crt")))
	require.NotNil(t, block)
	assert.Equal(t, served.Operator, block.Bytes, "the pool holds the operator authority's new certificate")
}

func TestAServingSignerIssuesItsNodeItsCertificateAtItsFirstCheck(t *testing.T) {
	n := newNodeEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { n.s.KeepAuthorities(ctx); close(done) }()
	assert.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(n.node.Dir, "tls.crt"))
		return err == nil
	}, 5*time.Second, 10*time.Millisecond, "the check at start issues the Node its certificate")
	cancel()
	<-done
}

func TestASignerWithNoNodeOrNoAuthoritiesIssuesNothing(t *testing.T) {
	blank := privateDir(t, t.TempDir())
	dir := filepath.Join(t.TempDir(), "node")
	s, err := signer.Open(signer.Options{Dir: blank, Log: quiet, Node: &signer.NodeOptions{ID: "control-1", Names: []string{"192.0.2.10"}, Dir: dir}})
	require.NoError(t, err)
	issued, err := s.RenewNode()
	require.NoError(t, err)
	assert.False(t, issued, "a blank signer holds no authority to issue with")
	assert.NoDirExists(t, dir)

	e := newEnv(t)
	issued, err = e.s.RenewNode()
	require.NoError(t, err)
	assert.False(t, issued, "a signer given no Node issues none")
}

type pairFiles struct{ cert, key []byte }

// otherNode is a Node certificate another cluster's signer issued.
func otherNode(t *testing.T, e *env) pairFiles {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "node")
	s, err := signer.Open(signer.Options{Dir: e.dir, Log: quiet, Node: &signer.NodeOptions{ID: "control-1", Names: []string{"192.0.2.10"}, Dir: dir}})
	require.NoError(t, err)
	_, err = s.RenewNode()
	require.NoError(t, err)
	return pairFiles{cert: mustRead(t, filepath.Join(dir, "tls.crt")), key: mustRead(t, filepath.Join(dir, "tls.key"))}
}

func ips(c *x509.Certificate) []string {
	var out []string
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return b
}
