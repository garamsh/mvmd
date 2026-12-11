//go:build qemu_real

package tests_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/hostapi"
	"github.com/garamsh/naru/lib/wire"
	"github.com/garamsh/naru/tooling/qemu/internal/fixture"
	"github.com/garamsh/naru/tooling/qemu/internal/node"
	"github.com/garamsh/naru/tooling/qemu/internal/route"
	"github.com/garamsh/naru/tooling/qemu/internal/seed"
)

// The tests of the reset and of maintenance mode (naru ADR 0082). A reset is carried out at the next boot, and
// QEMU runs with -no-reboot, so a host that reboots for one ends its QEMU process, which is what each test
// waits on, and the Node is then started again on its disks, as a hypervisor does.

// hostRoutePort is the port of node-1's second NIC where the route to the joined host's API listens.
const hostRoutePort = "7481"

var hostIDLine = regexp.MustCompile(`"hostId": "([^"]+)"`)

// hostIDOf is the ID the host API at file reports, which a reset confirms.
func hostIDOf(t *testing.T, file reach) string {
	t.Helper()
	r := hctl(file, []string{"host"})
	require.NoError(t, r.Err, r.refusal())
	m := hostIDLine.FindStringSubmatch(r.Stdout)
	require.NotNil(t, m, r.Stdout)
	return m[1]
}

// joinedRoot is root at the Node API and the host API of the host joinedHost admitted as id, through
// node-1's route: the host serves the certificate its admission issued under the signer's host
// authority, for its host ID, and trusts root's certificate (naru ADR 0080).
func (f *fleet) joinedRoot(id string) (nodeAPI, hostAPI node.Person) {
	via := f.forward(1, hostRoutePort)
	at := func(port string) node.Person {
		addr, stop, err := route.Forward(f.t.Context(), via, net.JoinHostPort(nodeIP(2), port))
		require.NoError(f.t, err)
		f.t.Cleanup(stop)
		return f.c.Root.Person.At(addr, f.c.Root.HostCA, id)
	}
	return at(wire.NodeAPIPort), at(wire.HostAPIPort)
}

// resetJoined has root's host API ask the joined host id for a reset of scope.
func resetJoined(t *testing.T, host node.Person, scope, confirm string) result {
	t.Helper()
	return nrun(append(append([]string{"reset"}, host.Args()...), "--scope", scope, "--confirm", confirm)...)
}

// patchedJoinedHost joins a host from the seed and applies a patch through its Node API as root. It
// returns the host and root at its two APIs, the revision the join stored, and the stored configuration
// after the patch.
func patchedJoinedHost(t *testing.T) (nd *node.Node, id string, admin, host node.Person, joined int, stored []byte) {
	t.Helper()
	f, nd, id, _ := joinedHost(t)
	admin, host = f.joinedRoot(id)
	eventually(t, "the joined host's Node API answers root", func() bool { return ctl(admin, "version").Err == nil })
	joined = revisionOf(t, admin)
	require.NoError(t, ctl(admin, "apply", "-f", patchFile(t, idle("1m"))).Err)
	require.Equal(t, joined+1, revisionOf(t, admin), "the patch is stored as the revision after the join's")
	return nd, id, admin, host, joined, storeOf(t, nd)
}

func TestFleet_AResetOfAJoinedHostsStoreReturnsItToTheConfigurationItsJoinBrought(t *testing.T) {
	nd, id, admin, host, joined, _ := patchedJoinedHost(t)

	// The control: a reset that names another host's ID is refused and the host does not reboot.
	require.Error(t, resetJoined(t, host, "store", id+"-other").Err, "a reset aimed at another host is refused")
	select {
	case <-nd.Done():
		t.Fatal("a refused reset rebooted the host")
	case <-time.After(5 * time.Second):
	}

	// Scope store removes the stored configuration, so the seed's join form runs again as the base: the
	// host holds its certificate and the configuration its join brought back, and applies that again
	// (naru ADR 0058), without the patch.
	r := resetJoined(t, host, "store", id)
	require.NoError(t, r.Err, r.Stderr)
	select {
	case <-nd.Done():
	case <-time.After(bootTimeout):
		t.Fatal("the host did not reboot for the reset")
	}
	require.NoError(t, nd.Reboot())
	// The boot after the reset runs the base and applies the join's configuration again, which ends in a
	// reboot; the boot after that runs it as the stored configuration.
	awaitRestarting(t, nd, "the host serves its Node API again on the configuration its join brought", func() bool {
		return strings.Contains(nd.Console(), "running the stored configuration") && ctl(admin, "version").Err == nil
	})
	assert.Equal(t, joined, revisionOf(t, admin), "the host is back at the join's revision")
	assert.NotContains(t, pids(t, admin), "naru49-idle", "the patch is gone with the store")
}

// TestFleet_AResetOfAJoinedHostsDataKeepsItsStoredConfiguration resets a joined host's data disk but
// for what scope data keeps (naru ADR 0129): the stored configuration, and the host's key and the
// certificate its admission issued, so the host serves both APIs again for its host ID under the
// signer's authority, with no new enrolment, which its spent seed key would not pass.
func TestFleet_AResetOfAJoinedHostsDataKeepsItsStoredConfiguration(t *testing.T) {
	nd, id, admin, host, joined, stored := patchedJoinedHost(t)
	r := resetJoined(t, host, "data", id)
	require.NoError(t, r.Err, r.Stderr)
	awaitRebootAndRestart(t, nd, admin)
	require.NoError(t, nd.WaitFor(t.Context(), bootTimeout, "resetting as the host asked", "scope=data"))
	assert.Equal(t, joined+1, revisionOf(t, admin), "a reset of the data leaves the stored configuration")
	assert.Equal(t, stored, storeOf(t, nd))
	eventually(t, "the host API answers root with the certificate the host had", func() bool {
		return hctl(host, []string{"host"}).Err == nil
	})
	assert.Equal(t, id, hostIDOf(t, host), "the host keeps its host ID")
	assert.NotContains(t, nd.Console(), "boot refused")
}

// TestNode_ASignerHostsDataIsResetOnlyWithARestoreForItAndItsSignerRestoresItselfAtTheNextBoot has
// root ask the signer's own host for a reset (naru ADR 0129): scope all is refused, and scope data is
// refused until the stored configuration holds spec.signer.restore with root's request for this
// Node's metadata.name, which is not the host ID the reset is confirmed with. Root then applies the restore through the Node API, with the recovery key and its
// passphrase as the signer's files, as the runbook has it, and resets the data: at the next boot
// the signer, whose directory the reset cleared, restores itself from the bundle, and root reaches
// the Node API again with the host authority it had.
func TestNode_ASignerHostsDataIsResetOnlyWithARestoreForItAndItsSignerRestoresItselfAtTheNextBoot(t *testing.T) {
	c := start(t, node.ClusterSpec{N: 1, GenNode: true, NodeAPI: true, Host: true})
	nd, admin, host := c.Nodes[0], c.API.Admin, c.Host.Provisioner
	eventually(t, "the host API answers root", func() bool { return hctl(host, []string{"host"}).Err == nil })
	id := hostIDOf(t, host)
	name := "naru-" + nd.Name
	require.NotEqual(t, name, id, "the restore names metadata.name, not the host ID, or this test would not tell them apart")

	for scope, want := range map[string]string{
		"data": "the configuration has no spec.signer.restore",
		"all":  "a reset of scope all is refused: re-install the host from the release disks",
	} {
		r := resetJoined(t, host, scope, id)
		require.Error(t, r.Err, "scope %s", scope)
		assert.Contains(t, r.refusal(), "host API 409", "scope %s", scope)
		assert.Contains(t, r.refusal(), want, "scope %s", scope)
	}
	select {
	case <-nd.Done():
		t.Fatal("a refused reset rebooted the host")
	case <-time.After(5 * time.Second):
	}

	dir := t.TempDir()
	bundle, authz := filepath.Join(dir, "signer.bundle"), filepath.Join(dir, "restore.authorisation")
	root := []string{"--admin", c.Root.File, "--passphrase-file", c.Root.Passphrase}
	r := nrun(append(append([]string{"signer", "bundle"}, root...), "--host-ca", c.Root.HostCA, "--endpoint", c.API.Addr, "--out", bundle)...)
	require.NoError(t, r.Err, r.refusal())
	r = nrun(append(append([]string{"signer", "restore"}, root...), "--bundle", bundle, "--host-id", name, "--ttl", "1h", "--out", authz)...)
	require.NoError(t, r.Err, r.refusal())
	read := func(file string) string {
		b, err := os.ReadFile(file)
		require.NoError(t, err)
		return string(b)
	}
	signerOwner := map[string]any{"uid": 6001, "gid": 6001}
	patch, err := json.Marshal(map[string]any{"spec": map[string]any{
		"signer": map[string]any{"bootstrap": nil, "restore": map[string]any{
			"bundle": base64.StdEncoding.EncodeToString([]byte(read(bundle))), "authorisation": read(authz),
			"recoveryKey": "/run/harness/recovery.key", "passphraseFile": "/run/harness/recovery.pass",
		}},
		"files": []any{
			map[string]any{"path": "/run/harness/recovery.key", "mode": "0600", "content": read(c.Root.RecoveryKey), "owner": signerOwner},
			map[string]any{"path": "/run/harness/recovery.pass", "mode": "0600", "content": read(c.Root.Passphrase), "owner": signerOwner},
		},
	}})
	require.NoError(t, err)
	applied := ctl(admin, "apply", "-f", patchFile(t, string(patch)), "--mode", "no-reboot")
	require.NoError(t, applied.Err, applied.refusal())
	stored := revisionOf(t, admin)

	// hostd restarts with the restore's path when init applies it, and takes the reset from then on.
	eventually(t, "the reset of scope data is taken once the configuration holds the restore", func() bool {
		return resetJoined(t, host, "data", id).Err == nil
	})
	select {
	case <-nd.Done():
	case <-time.After(bootTimeout):
		t.Fatal("the host did not reboot for the reset")
	}
	require.NoError(t, nd.Reboot())
	require.NoError(t, nd.WaitFor(t.Context(), bootTimeout, "resetting as the host asked", "scope=data"))
	require.NoError(t, nd.WaitFor(t.Context(), bootTimeout, "restored the authorities from a bundle"), "the signer restores itself from the stored configuration")
	eventually(t, "root reaches the restored signer's Node API with the host authority it had", func() bool {
		return ctl(admin, "version").Err == nil
	})
	assert.Equal(t, stored, revisionOf(t, admin), "a reset of the data leaves the stored configuration")
	eventually(t, "the host API answers root again", func() bool { return hctl(host, []string{"host"}).Err == nil })
}

// joinedHost boots the host of Node 2 from the installation seed beside a control host, admits it and
// waits until orch hears from it with the configuration orch built, as the join test does. A join ends in
// a reboot (naru ADR 0058), so the host it returns is in its second boot, serving its API, and firstBoot is the
// console of the boot before, which the second boot's console does not repeat.
func joinedHost(t *testing.T) (f *fleet, nd *node.Node, id, firstBoot string) {
	t.Helper()
	return joinedHostWith(t)
}

// joinedHostWith is joinedHost with profile added to gen host-profile's flags: what orch builds the
// host's configuration with.
func joinedHostWith(t *testing.T, profile ...string) (f *fleet, nd *node.Node, id, firstBoot string) {
	t.Helper()
	certs, err := fixture.ServerCerts(net.ParseIP(nodeIP(1)))
	require.NoError(t, err)
	f = newFleet(t, fleetOpts{
		controls:        1,
		imageRepository: nodeIP(1) + ":" + joinRegistryPort + "/test/entry",
		forward:         []string{hostRoutePort},
		services: []node.ExtraService{{
			// The joined host is on the Nodes' network only, which the test host does not reach: node-1
			// routes the test host's connections to the host's API, and to nothing else.
			Name: "naru55-hostroute", Binary: path.Join(fixture.GuestRoot, "bin/naru-mvmroute"),
			Args: []string{"--listen", node.HostNICAddress + ":" + hostRoutePort, "--prefix", nodeIP(2) + "/32"},
		}, {
			Name: "naru55-joinregistry", Binary: path.Join(fixture.GuestRoot, "bin/naru-registry"),
			Args: []string{"-listen", nodeIP(1) + ":" + joinRegistryPort, "-dir", path.Join(fixture.GuestRoot, "registry"),
				"-cert", harnessRegistry + ".crt", "-key", harnessRegistry + ".key"},
		}},
		userData: func(_ node.Config, file string) error {
			if err := seed.Append(file, map[string]any{"path": harnessRegistry + ".crt", "content": string(certs.Cert)}, "spec", "files"); err != nil {
				return err
			}
			return seed.Append(file, map[string]any{"path": harnessRegistry + ".key", "mode": "0600", "content": string(certs.Key)}, "spec", "files")
		},
	})
	f.startOrch()
	created := f.must(f.orch("enroll-key", "create"), "enroll-key create")
	secret := secretLine.FindStringSubmatch(created)
	require.NotNil(t, secret, created)
	orchURL := "https://" + nodeIP(1) + ":" + orchPort
	iso := filepath.Join(f.dir, "seed.iso")
	f.must(nrun("host", "install-seed", "--orch-url", orchURL, "--orch-ca-sha256", f.caSHA, "--enroll-key", f.file("enroll.key", secret[1]+"\n"), "--out", iso), "host install-seed")
	file := filepath.Join(f.dir, "host-profile.yaml")
	f.must(nrun(append([]string{"gen", "host-profile", "--firecracker-sha256", inputs.FirecrackerSHA256,
		"--machine-pool", "10.77.0.0/16", "--orch-url", orchURL, "--orch-ca-sha256", f.caSHA,
		"--registry", "host=" + nodeIP(1) + ":" + joinRegistryPort + ",ca=" + f.file("registry-ca.pem", string(certs.CA)),
		"--host-management-prefix", managementPrefix, "--host-egress-interface", "eth0", "--host-tunnel-port", "51820", "--out", file}, profile...)...), "gen host-profile")
	f.must(f.orch("host", "profile", "set", "-f", file), "host profile set")

	const total = 2
	f.serveDHCP(total, 2)
	nd = f.bootFromSeed(iso, 2, total)
	p := f.pendingWith(node.QEMUNetwork(2, total).MAC)
	id = f.admit(p.Code, node.HostRegion)
	require.NoError(t, nd.WaitFor(t.Context(), bootTimeout, joinApplied), "the host applied its configuration")
	firstBoot = nd.Console()
	// orch may hear from the host in its first boot, before the reboot the join ends in, so the second
	// boot is awaited by its own console: it runs the stored configuration, and then hostd serves.
	awaitRestarting(t, nd, "orch hears from the host in its second boot", func() bool {
		if !strings.Contains(nd.Console(), "running the stored configuration") || !strings.Contains(nd.Console(), "naru-hostd serving") {
			return false
		}
		for _, h := range f.hostList(1) {
			if h.ID == id {
				return !h.LastSeen.IsZero()
			}
		}
		return false
	})
	return f, nd, id, firstBoot
}

// orchHostClient is a host API client at addr, the joined host's API reached through node-1's route, that
// presents orch's certificate, which the host trusts and which holds the provisioner role (naru ADR 0017), and
// that checks nothing of the host's certificate.
func (f *fleet) orchHostClient(t *testing.T, addr string) *hostapi.Client {
	t.Helper()
	via := f.forward(1, hostRoutePort)
	pair, err := tls.LoadX509KeyPair(filepath.Join(f.dir, orchName(1)+".crt"), f.keys[1])
	require.NoError(t, err)
	return hostapi.NewClient("https://"+addr, &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{Certificates: []tls.Certificate{pair}, InsecureSkipVerify: true},
		DisableKeepAlives: true,
		DialContext:       func(context.Context, string, string) (net.Conn, error) { return route.Dial(via, addr) },
	}})
}

func TestFleet_AWipeOfTheDataDiskMakesTheHostFormatItAgainAtItsNextBoot(t *testing.T) {
	f, nd, id, firstBoot := joinedHost(t)
	formatted := func() int { return strings.Count(nd.Console(), "data disk formatted as ext4") }
	require.Equal(t, 1, strings.Count(firstBoot, "data disk formatted as ext4"), "the control: the blank data disk was formatted at the first boot")
	api := nodeIP(2) + ":7443"

	_, err := f.orchHostClient(t, api).Reset(t.Context(), hostapi.ResetRequest{Scope: hostapi.ResetAll, Confirm: id})
	require.NoError(t, err)
	select {
	case <-nd.Done():
	case <-time.After(bootTimeout):
		t.Fatal("the host did not reboot")
	}
	require.NoError(t, nd.Reboot())

	// The console is the new boot's: the disk it finds is blank, so init formats it as it did on the first boot.
	require.NoError(t, nd.WaitFor(t.Context(), bootTimeout, "resetting as the host asked", "scope=all"))
	require.NoError(t, nd.WaitFor(t.Context(), bootTimeout, "data disk formatted as ext4"))
	assert.Equal(t, 1, formatted(), "this boot formatted the disk")
	// The host enrolls again from its seed, as a new host, and its seed's key, spent by the first
	// admission, is refused (naru ADR 0121): a wiped host is given a new seed.
	require.NoError(t, nd.WaitFor(t.Context(), bootTimeout, enrollRefusal), "the spent key is refused")
	assert.Empty(t, f.pending(), "and the host does not wait for admission")
}

func TestFleet_ARefusedHostIsReachableInMaintenanceByACertificateUnderOrchsAuthorityAndRefusedOnceItIsRevoked(t *testing.T) {
	f, nd, id, _ := joinedHost(t)
	api := nodeIP(2) + ":7443"
	_, err := f.orchHostClient(t, api).Maintenance(t.Context())
	require.Error(t, err, "the control: a host that booted is not in maintenance, and answers 404")
	var apiErr *hostapi.Error
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusNotFound, apiErr.Status)

	// The operator breaks the seed and restarts the host: the boot is refused. The seed names no
	// orch, so maintenance takes the anchor the last good boot stored.
	require.NoError(t, nd.ReplaceUserData([]byte("spec: [this is not a NodeConfig"), []byte("version: 2\n")))
	require.NoError(t, nd.Reboot())
	require.NoError(t, nd.WaitFor(t.Context(), bootTimeout, "boot refused"))

	var m hostapi.Maintenance
	eventually(t, "a certificate of orch's authority reads the maintenance report", func() bool {
		var err error
		m, err = f.orchHostClient(t, api).Maintenance(t.Context())
		return err == nil
	})
	assert.Equal(t, id, m.HostID)
	assert.NotEmpty(t, m.Reason)

	// Root revokes the certificate: maintenance refuses it once its list reaches the host.
	serial := hostCertSerial(t, f.forward(1, orchPort))
	f.must(nrun("operator", "revoke", "--admin", f.root.file, "--passphrase-file", f.pass, "--serial", serial, "--host-ca", f.c.Root.HostCA, "--endpoint", f.c.API.Addr), "revoke orch's certificate")
	eventually(t, "maintenance refuses the revoked certificate", func() bool {
		_, err := f.orchHostClient(t, api).Maintenance(t.Context())
		return err != nil
	})
}
