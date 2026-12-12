//go:build qemu_real

package fleet_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/tooling/qemu/internal/distro"
)

// clusterFile is where each member is given the cluster file, the default of gen cluster-host.
const clusterFile = "/etc/mvmd/cluster.json"

// writeClusterFile gives every control host the same cluster file, as an operator's provisioning
// does (docs/operations/cluster-input.md): the control hosts in order, the first bootstrapping,
// each at its fleet address with its own Machine prefix, and the fleet network both the
// management prefix and forbidden, as a home LAN is.
func (f *fleet) writeClusterFile() {
	type member struct {
		Name          string `json:"name"`
		Address       string `json:"address"`
		MachinePrefix string `json:"machinePrefix"`
	}
	var members []member
	for _, i := range f.controls() {
		members = append(members, member{Name: hostName(i), Address: nodeIP(i), MachinePrefix: machinePrefix(i)})
	}
	b, err := json.MarshalIndent(map[string]any{
		"version": 1, "members": members, "managementPrefix": managementPrefix, "egressInterface": distro.FleetNIC,
		"forbiddenPrefixes": []string{managementPrefix}, "region": "eu-1",
	}, "", "  ")
	require.NoError(f.t, err)
	for _, i := range f.controls() {
		f.put(i, clusterFile, 0o644, "root", string(b)+"\n")
	}
}

// genUnit has mvmctl gen cluster-host write the unit's flags on member i, as the operator runs it
// there.
func (f *fleet) genUnit(i int, unit string, extra ...string) {
	words := append([]string{"mvmctl", "gen", "cluster-host", "--host", hostName(i), "--unit", unit}, extra...)
	f.sh(i, strings.Join(words, " "))
}

// verifiedSerial is the serial of the certificate host i's API serves, checked against the signer's
// host authority alone for the host's ID.
func (f *fleet) verifiedSerial(i int) (string, error) {
	roots := x509.NewCertPool()
	require.True(f.t, roots.AppendCertsFromPEM([]byte(f.hostAuthority)))
	conn, err := tls.Dial("tcp", f.hostAPI(i), &tls.Config{RootCAs: roots, ServerName: hostName(i), MinVersion: tls.VersionTLS13})
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.Text(16), nil
}

// Three package hosts bootstrap a new cluster from one cluster file with no init and no harness
// authority (ADR 0091, #963): the first initialises the signer, the others join it as replicas,
// orch is one static cluster of the three, and each host's hostd serves the pair its own signer
// issued, enrolls with its own member and is admitted. The cluster is three etcd members: with the
// first host gone, the other two keep a quorum and answer.
func TestFleet_ThreePackageHostsBootstrapANewClusterFromOneFileAndEachServesItsOwnSignersPair(t *testing.T) {
	f := newFleet(t, fleetOpts{controls: 3, cluster: true})
	f.startOrch()

	ids := map[int]string{}
	for _, i := range f.controls() {
		ids[i] = f.admit(f.enroll(i, f.enrollmentKey()), "eu-1")
	}
	for _, i := range f.controls() {
		eventually(t, hostName(i)+" says it was admitted", func() bool { return f.saysAdmitted(i) })
		assert.Equal(t, hostName(i), ids[i], "the host enrolls under its member's name")
	}

	for _, i := range f.controls() {
		want := parseCert(t, f.read(i, "/var/lib/naru/signer/node/tls.crt")).SerialNumber.Text(16)
		got, err := f.verifiedSerial(i)
		require.NoError(t, err, "%s's API chains to the signer's host authority for its name", hostName(i))
		assert.Equal(t, want, got, "%s serves the pair its own signer issued", hostName(i))
		f.must(nrun(append([]string{"microvm", "list"}, f.hostAs(i, f.root)...)...), hostName(i)+"'s API answers root")
		// The rule `a Machine to a forbidden prefix` is written once the host has a Machine, so the host
		// with none shows the prefix it will drop in the host API's answer and the table that holds the rule.
		assert.Contains(t, f.must(nrun(append([]string{"host"}, f.hostAs(i, f.root)...)...), hostName(i)+"'s host"), managementPrefix, "%s forbids its Machines the LAN", hostName(i))
		assert.Contains(t, f.sh(i, "nft list chain inet naru forward"), "forged source", "%s has its Machines' forward chain", hostName(i))
	}
	eventually(t, "orch has seen every host", func() bool {
		out := f.must(f.orch("host", "list"), "host list")
		for _, i := range f.controls() {
			line := lineOf(out, ids[i])
			if line == "" || strings.Contains(line, "never") {
				return false
			}
		}
		return true
	})

	f.node(1).Stop()
	for _, i := range []int{2, 3} {
		eventually(t, fmt.Sprintf("orch on %s answers with the first member gone", hostName(i)), func() bool {
			return f.orchAs(f.root, i, "host", "list").Err == nil
		})
	}
}

// lineOf is the line of out whose first field is id, or "".
func lineOf(out, id string) string {
	for line := range strings.SplitSeq(out, "\n") {
		if fs := strings.Fields(line); len(fs) > 0 && fs[0] == id {
			return line
		}
	}
	return ""
}
