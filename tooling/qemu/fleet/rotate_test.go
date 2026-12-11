//go:build qemu_real

package fleet_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hostKeyDir is where mvm-hostd keeps the host's key and the certificate orch had the signer issue it.
const hostKeyDir = "/var/lib/naru/hostd"

// hostPair copies the pair host i enrolled with, or was last rotated to, into the fleet's directory,
// as files only this user reads, and returns their paths. The pair's key is never printed.
func (f *fleet) hostPair(i int, name string) (crt, key string) {
	f.t.Helper()
	eventually(f.t, hostName(i)+" holds the pair it enrolled with", func() bool {
		return f.node(i).Run(f.t.Context(), "test -s "+hostKeyDir+"/host.crt", nil).Err == nil
	})
	return f.file(name+".crt", f.read(i, hostKeyDir+"/host.crt")), f.file(name+".key", f.read(i, hostKeyDir+"/host.key"))
}

// serialOfFile is the serial, in hex, of the first certificate of a PEM file.
func serialOfFile(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block, file)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert.SerialNumber.Text(16)
}

// heartbeatStatus is the status orch at addr answers a heartbeat from the pair in the two files, or the
// error of a handshake orch refused.
func heartbeatStatus(addr, certFile, keyFile string) (int, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return 0, err
	}
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{Certificates: []tls.Certificate{pair}, InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}}
	resp, err := c.Post("https://"+addr+"/v1/heartbeat", "application/json", nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

// served is the certificate mvm-hostd at addr presents, or nil when the handshake fails.
func served(addr string) *x509.Certificate {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState().PeerCertificates[0]
}

// servedSerial is the serial, in hex, of the certificate mvm-hostd at addr presents.
func servedSerial(t *testing.T, addr string) string {
	t.Helper()
	c := served(addr)
	require.NotNil(t, c, "the host at %s answers a handshake", addr)
	return c.SerialNumber.Text(16)
}

// adminSigner are the flags of a signer command root signs, reaching the first signer on its socket.
func (f *fleet) adminSigner(args ...string) []string {
	return append(append(args, "--admin", f.root.file, "--passphrase-file", f.pass), f.viaSigner()...)
}

// Rotating a running host (naru ADR 0077): the host takes the new pair first, uses it with orch, and only then
// does the signer revoke what it held, so orch hears the host throughout; a client presenting the old pair
// is refused once the revocation list reaches orch.
func TestFleet_RotatingARunningHostDeliversTheNewPairBeforeTheOldIsRevoked(t *testing.T) {
	f := newFleet(t, fleetOpts{controls: 1, hosts: 1})
	f.startOrch()
	h := f.hosts()[0]
	f.enrollAndAdmit("eu-1")
	hosts := f.hostList(1)
	require.Len(t, hosts, 1)
	id := hosts[0].ID
	lastSeen := func() time.Time {
		if hs := f.hostList(1); len(hs) > 0 {
			return hs[0].LastSeen
		}
		return time.Time{}
	}
	eventually(t, "orch hears from the host", func() bool { return !lastSeen().IsZero() })

	oldCrt, oldKey := f.hostPair(h, "old")
	oldSerial := serialOfFile(t, oldCrt)
	orchAddr := f.forward(1, orchPort)
	code, err := heartbeatStatus(orchAddr, oldCrt, oldKey)
	require.NoError(t, err, "orch takes the pair the host enrolled with before the rotation")
	require.Equal(t, http.StatusNoContent, code)

	before := lastSeen()
	// The certificate orch had the signer issue names the host's ID, which the rotation reaches it by.
	out := f.must(nrun(f.adminSigner("signer", "rotate-host", "--host-id", id,
		"--host", f.hostAPI(h), "--host-server-name", id, "--host-ca", f.hostCAs())...), "rotate the running host's pair")

	// The host holds and uses the new pair: its key directory has it, and orch hears the host again.
	var newCrt string
	eventually(t, "the host holds the new pair", func() bool {
		newCrt, _ = f.hostPair(h, "new")
		return serialOfFile(t, newCrt) != oldSerial
	})
	newSerial := serialOfFile(t, newCrt)
	assert.Contains(t, out, newSerial, "mvmctl reports the serial the host reports with")
	eventually(t, "orch hears the host again with the new pair", func() bool { return lastSeen().After(before) })

	// The old serial is revoked: orch refuses a client that presents the old pair.
	eventually(t, "orch refuses the old pair", func() bool {
		code, err := heartbeatStatus(orchAddr, oldCrt, oldKey)
		return err != nil || code != http.StatusNoContent
	})
	// The host stays up, and its own API still takes root's person.
	f.must(nrun(append([]string{"microvm", "list"}, f.hostAs(h, f.root)...)...), "the host's API after the rotation")
}

// The whole cycle of the pair the operator configured the host with (naru ADR 0077): it is registered by
// its serial, the rotation delivers a new serving pair to the running host and only then revokes the
// configured one, the host keeps serving and is reachable throughout, and after a restart from the
// configuration that still carries the revoked pair it serves the pair it stored and does not say it
// refuses.
func TestFleet_RotatingAHostRevokesAnOfflinePairRegisteredBySerialAndTheHostServesTheNewPairAfterARestart(t *testing.T) {
	f := newFleet(t, fleetOpts{controls: 1, hosts: 1})
	f.startOrch()
	h := f.hosts()[0]
	f.enrollAndAdmit("eu-1")
	hosts := f.hostList(1)
	require.Len(t, hosts, 1)
	id := hosts[0].ID
	api := f.hostAPI(h)

	// The pair in hostd's --cert, from the harness's authority, which the signer cannot know of until
	// the operator registers its serial.
	configured := f.file("configured.crt", f.read(h, hostdEtc+"/tls.crt"))
	configuredSerial := serialOfFile(t, configured)
	f.must(nrun(f.adminSigner("signer", "register-host", "--host-id", id, "--cert", configured)...), "register the offline pair by its serial")

	// The host serves the pair it was given at its admission until the rotation and the rotated one
	// after it, so rotate-host and the calls after it trust both authorities, as a deployment that
	// rotates such a host gives its clients (naru ADR 0077 item 8).
	oldSerial := servedSerial(t, api)
	out := f.must(nrun(f.adminSigner("signer", "rotate-host", "--host-id", id, "--host", api, "--host-server-name", id, "--host-ca", f.hostCAs())...), "rotate the host's pair")

	newSerial := servedSerial(t, api)
	assert.NotEqual(t, oldSerial, newSerial, "the host serves the new pair")
	assert.Contains(t, out, newSerial, "mvmctl reports the serial the host reports with")
	f.must(nrun(append([]string{"microvm", "list"}, f.hostAs(h, f.root)...)...), "the host stays reachable with the new pair")
	listed := f.must(nrun(f.adminSigner("signer", "lookup-host", "--host-id", id)...), "look the host's serials up")
	assert.Contains(t, listed, configuredSerial+" revoked", "the rotation revoked the configured pair")

	// Restarted from the configuration that still carries the revoked pair, it serves the stored one.
	const refusal = "refusing to serve with a revoked key"
	was := strings.Count(f.journal(h, "mvm-hostd.service"), refusal)
	f.sh(h, "systemctl restart mvm-hostd.service")
	eventually(t, "the restarted host serves the pair the rotation stored", func() bool {
		c := served(api)
		return c != nil && c.SerialNumber.Text(16) == newSerial
	})
	assert.Equal(t, was, strings.Count(f.journal(h, "mvm-hostd.service"), refusal), "it did not refuse: the pair it holds is not revoked")
	f.must(nrun(append([]string{"microvm", "list"}, f.hostAs(h, f.root)...)...), "the restarted host's API")
}

// Recovering a lost host (docs/operations/naru/recover-a-member-or-host.md part 2): the operator forgets the host
// with `mvmctl host remove` and revokes its certificates by the host ID with `mvmctl signer revoke-host`,
// which needs no serial. Every serial the signer holds for the host reads revoked afterwards, and orch
// answers 403 to a client that presents the host's pair: it checks the revocation list per request,
// after the handshake (docs/architecture/naru/orch.md, §The API).
func TestFleet_ARemovedLostHostIsRevokedByItsIDAndOrchRefusesItsPair(t *testing.T) {
	f := newFleet(t, fleetOpts{controls: 1, hosts: 1})
	f.startOrch()
	h := f.hosts()[0]
	f.enrollAndAdmit("eu-1")
	hosts := f.hostList(1)
	require.Len(t, hosts, 1)
	id := hosts[0].ID

	crt, key := f.hostPair(h, "lost")
	serial := serialOfFile(t, crt)
	orchAddr := f.forward(1, orchPort)
	code, err := heartbeatStatus(orchAddr, crt, key)
	require.NoError(t, err, "control: orch takes the host's pair before the host is revoked")
	require.Equal(t, http.StatusNoContent, code)

	lookup := f.adminSigner("signer", "lookup-host", "--host-id", id)
	listed := f.must(nrun(lookup...), "look the host's serials up")
	require.Contains(t, listed, serial+" valid", "the signer holds the host's serial and it is not revoked yet")

	f.must(f.orch("host", "remove", id), "forget the lost host")
	out := f.must(nrun(f.adminSigner("signer", "revoke-host", "--host-id", id)...), "revoke the lost host by its ID")
	assert.Contains(t, out, serial+" revoked", "revoke-host reports the host's serial revoked")
	assert.NotContains(t, out, " valid", "no serial of the host is left valid")

	listed = f.must(nrun(lookup...), "look the host's serials up again")
	assert.Contains(t, listed, serial+" revoked", "the signer reads every serial of the host as revoked")
	assert.NotContains(t, listed, " valid")

	eventually(t, "orch answers 403 to the lost host's pair", func() bool {
		code, err := heartbeatStatus(orchAddr, crt, key)
		return err == nil && code == http.StatusForbidden
	})
}
