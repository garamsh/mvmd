package cluster_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/mvmctl/internal/cluster"
)

// three is a cluster file of three members on a home LAN, which the Machines are kept off.
const three = `{
  "version": 1,
  "members": [
    {"name": "naru-1", "address": "192.168.0.31", "machinePrefix": "10.77.1.0/24"},
    {"name": "naru-2", "address": "192.168.0.32", "machinePrefix": "10.77.2.0/24"},
    {"name": "naru-3", "address": "192.168.0.33", "machinePrefix": "10.77.3.0/24"}
  ],
  "managementPrefix": "192.168.0.0/24",
  "egressInterface": "eth0",
  "forbiddenPrefixes": ["192.168.0.0/24", "fd00:1::/64"],
  "region": "aurora",
  "labels": {"pool": "bots"},
  "machineZone": "garam.run"
}`

const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func read(t *testing.T, s string) cluster.Spec {
	t.Helper()
	spec, err := cluster.Read(strings.NewReader(s))
	require.NoError(t, err)
	return spec
}

func render(t *testing.T, spec cluster.Spec, unit cluster.Unit, host string) map[string]string {
	t.Helper()
	files, err := spec.Render(unit, host, map[bool]string{true: pin}[unit == cluster.Hostd])
	require.NoError(t, err)
	got := map[string]string{}
	for _, f := range files {
		got[f.Path] = f.Content
		assert.Equal(t, "-rw-r--r--", f.Mode.String(), f.Path)
	}
	return got
}

// The first member listed is the one that bootstraps the cluster.
func TestSpec_TheFirstMemberListedBootstrapsTheCluster(t *testing.T) {
	assert.Equal(t, "naru-1", read(t, three).First().Name)
}

// The signer serves its socket, its peer listener at the member's address, and issues its own
// host the pair hostd serves.
func TestRender_TheSignerServesItsPeersAndIssuesItsOwnHostItsPair(t *testing.T) {
	got := render(t, read(t, three), cluster.Signer, "naru-2")
	assert.Equal(t, map[string]string{"mvm-signer.env": "MVM_SIGNER_ARGS=--dir=/var/lib/naru/signer --socket=/run/mvm-signer/signer.sock --socket-mode=0660" +
		" --peer-listen=192.168.0.32:7601 --peer-name=192.168.0.32" +
		" --node-id=naru-2 --node-name=192.168.0.32 --node-dir=/var/lib/naru/signer/node\n"}, got)
}

// Each member of orch starts in one static initial cluster of every member, and holds the
// cluster's forbidden prefixes and the Machine zone.
func TestRender_OrchStartsOneStaticClusterOfEveryMember(t *testing.T) {
	got := render(t, read(t, three), cluster.Orchd, "naru-3")
	assert.Equal(t, map[string]string{"mvm-orchd.env": "MVM_ORCHD_ARGS=--name=naru-3 --data-dir=/var/lib/naru/orch/etcd" +
		" --peer-url=https://192.168.0.33:7501 --client-url=https://192.168.0.33:7502" +
		" --initial-cluster=naru-1=https://192.168.0.31:7501,naru-2=https://192.168.0.32:7501,naru-3=https://192.168.0.33:7501 --initial-cluster-state=new" +
		" --listen=0.0.0.0:7500 --cert=/etc/mvmd/orch/orch.crt --key=/etc/mvmd/orch/orch.key --ca=/etc/mvmd/orch/ca.crt --host-ca=/etc/mvmd/orch/host-ca.crt" +
		" --signer-socket=/run/mvm-signer/signer.sock --snapshot-dir=/var/lib/naru/orch/snapshots" +
		" --revocation-public-key=/etc/mvmd/orch/revocation.pub --recovery-public-key=/etc/mvmd/orch/recovery.pub" +
		" --forbidden-prefix=192.168.0.0/24 --forbidden-prefix=fd00:1::/64 --machine-zone=garam.run\n"}, got)
}

// hostd serves the signer's pair for its host, enrolls with the member's own orch, reads the
// revocation list from the member's own signer, and keeps its Machines off the LAN; its host file
// holds the region and labels.
func TestRender_HostdServesTheSignersPairAndEnrollsWithItsOwnMember(t *testing.T) {
	got := render(t, read(t, three), cluster.Hostd, "naru-1")
	assert.Equal(t, map[string]string{
		"mvm-hostd.env": "MVM_HOSTD_ARGS=--listen=0.0.0.0:7443 --advertise=192.168.0.31:7443 --host-id=naru-1" +
			" --signer-pair --cert=/var/lib/naru/signer/node/tls.crt --key=/var/lib/naru/signer/node/tls.key --client-ca=/var/lib/naru/signer/node/client-ca.crt" +
			" --host-file=/etc/mvmd/hostd/host.json" +
			" --orch-url=https://192.168.0.31:7500 --orch-ca-sha256=" + pin + " --enroll-key-file=/etc/mvmd/hostd/enroll.key" +
			" --revocation-public-key=/etc/mvmd/hostd/revocation.pub --revocation-signer-socket=/run/mvm-signer/signer.sock" +
			" --management-prefix=192.168.0.0/24 --egress-interface=eth0 --machine-gateway=10.77.1.1" +
			" --forbidden-prefix=192.168.0.0/24 --forbidden-prefix=fd00:1::/64\n",
		"hostd/host.json": `{"labels":{"pool":"bots"},"region":"aurora"}` + "\n",
	}, got)
}

// A file with no labels and no zone renders an empty label set and no Machine API.
func TestRender_NoLabelsAndNoZoneRenderNone(t *testing.T) {
	s := strings.Replace(three, `,
  "labels": {"pool": "bots"},
  "machineZone": "garam.run"`, "", 1)
	require.NotEqual(t, three, s)
	spec := read(t, s)
	assert.Equal(t, `{"labels":{},"region":"aurora"}`+"\n", render(t, spec, cluster.Hostd, "naru-1")["hostd/host.json"])
	assert.NotContains(t, render(t, spec, cluster.Orchd, "naru-1")["mvm-orchd.env"], "--machine-zone")
}

func TestRender_RefusesAHostThatIsNoMemberAUnitItDoesNotKnowAndHostdWithoutThePin(t *testing.T) {
	spec := read(t, three)
	_, err := spec.Render(cluster.Signer, "naru-4", "")
	assert.EqualError(t, err, `"naru-4" is not a member of the cluster, whose members are naru-1, naru-2, naru-3`)
	_, err = spec.Render("proxy", "naru-1", "")
	assert.EqualError(t, err, `unit "proxy" is not one of signer, orchd, hostd`)
	_, err = spec.Render(cluster.Hostd, "naru-1", "")
	assert.ErrorContains(t, err, "hostd's flags need the orch authority's key SHA-256")
	_, err = spec.Render(cluster.Hostd, "naru-1", strings.ToUpper(pin))
	assert.ErrorContains(t, err, "64 lower-case hex digits")
}

// Each way a file cannot bootstrap a cluster is refused, and named.
func TestRead_RefusesAFileNoClusterCanBeBootstrappedFrom(t *testing.T) {
	for name, tc := range map[string]struct{ from, to, want string }{
		"another version": {`"version": 1`, `"version": 2`, "version is 2; this release reads version 1"},
		"an even count": {`,
    {"name": "naru-3", "address": "192.168.0.33", "machinePrefix": "10.77.3.0/24"}`, "", "members has 2 entries; it needs an odd number"},
		"a misspelt key":                     {`"region"`, `"regoin"`, `unknown field "regoin"`},
		"an unmasked management prefix":      {`"managementPrefix": "192.168.0.0/24"`, `"managementPrefix": "192.168.0.1/24"`, "managementPrefix 192.168.0.1/24 is not a masked IPv4 prefix"},
		"no egress interface":                {`"egressInterface": "eth0"`, `"egressInterface": ""`, "egressInterface is empty"},
		"no region":                          {`"region": "aurora"`, `"region": ""`, "region is empty"},
		"a zone that is no name":             {`"garam.run"`, `"garam run"`, `machineZone "garam run" is not a DNS name`},
		"an unmasked forbidden prefix":       {`["192.168.0.0/24",`, `["192.168.0.1/24",`, "forbiddenPrefixes holds 192.168.0.1/24, which is not a masked prefix"},
		"a name that is no label":            {`"naru-2"`, `"Naru_2"`, `members[1].name "Naru_2" is not a DNS label`},
		"a name twice":                       {`"naru-2"`, `"naru-1"`, `members[1].name "naru-1" is another member's`},
		"an IPv6 address":                    {`"192.168.0.32"`, `"fd00::32"`, "members[1].address fd00::32 is not an IPv4 address"},
		"an address off the network":         {`"192.168.0.32"`, `"192.168.1.32"`, "members[1].address 192.168.1.32 is outside managementPrefix 192.168.0.0/24"},
		"an address twice":                   {`"192.168.0.33"`, `"192.168.0.31"`, "members[2].address 192.168.0.31 is another member's"},
		"a Machine prefix twice":             {`"10.77.3.0/24"`, `"10.77.0.0/16"`, "members[2].machinePrefix 10.77.0.0/16 overlaps 10.77.1.0/24, another member's"},
		"a Machine prefix too narrow":        {`"10.77.3.0/24"`, `"10.77.3.0/31"`, "members[2].machinePrefix 10.77.3.0/31 is not a masked IPv4 prefix of /30 or wider"},
		"a Machine prefix on the network":    {`"10.77.3.0/24"`, `"192.168.0.128/25"`, "members[2].machinePrefix 192.168.0.128/25 overlaps managementPrefix 192.168.0.0/24"},
		"a Machine prefix that is forbidden": {`"fd00:1::/64"`, `"10.77.3.0/24"`, "members[2].machinePrefix 10.77.3.0/24 overlaps the forbidden prefix 10.77.3.0/24"},
	} {
		t.Run(name, func(t *testing.T) {
			s := strings.Replace(three, tc.from, tc.to, 1)
			require.NotEqual(t, three, s, "the case changes the file")
			_, err := cluster.Read(strings.NewReader(s))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// Every problem of a file is named at once, so one edit fixes them all.
func TestRead_NamesEveryProblemAtOnce(t *testing.T) {
	s := strings.NewReplacer(`"region": "aurora"`, `"region": ""`, `"egressInterface": "eth0"`, `"egressInterface": ""`).Replace(three)
	_, err := cluster.Read(strings.NewReader(s))
	require.Error(t, err)
	assert.Equal(t, "egressInterface is empty\nregion is empty", err.Error())
}

func TestRead_RefusesASecondValue(t *testing.T) {
	_, err := cluster.Read(strings.NewReader(three + "\n{}"))
	assert.EqualError(t, err, "the cluster file holds more than one JSON value")
}

func TestMember_GatewayIsTheFirstAddressOfItsMachinePrefix(t *testing.T) {
	assert.Equal(t, "10.77.2.1", read(t, three).Members[1].Gateway().String())
}

// The example of docs/operations/cluster-input.md, which aurora's provisioning follows, is a file
// gen cluster-host takes.
func TestRead_TakesTheExampleOfTheInputSpecification(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "operations", "cluster-input.md"))
	if os.IsNotExist(err) {
		t.Skip("the documents are not beside this module")
	}
	require.NoError(t, err)
	_, rest, ok := strings.Cut(string(b), "## 4. The cluster file")
	require.True(t, ok)
	_, rest, ok = strings.Cut(rest, "```json\n")
	require.True(t, ok)
	example, _, ok := strings.Cut(rest, "```")
	require.True(t, ok)
	spec := read(t, example)
	assert.Len(t, spec.Members, 3)
	assert.Equal(t, "naru-1", spec.First().Name)
}

// withHost is three with a fourth host that runs Machines alone.
func withHost(t *testing.T) cluster.Spec {
	t.Helper()
	s := strings.Replace(three, `"managementPrefix"`, `"hosts": [{"name": "naru-4", "address": "192.168.0.34", "machinePrefix": "10.77.4.0/24"}],
  "managementPrefix"`, 1)
	require.NotEqual(t, three, s)
	return read(t, s)
}

// A host that runs Machines alone has no signer: it serves the pair its admission has the first
// member's signer issue (ADR 0092), takes its clients' authorities from a file the operator puts,
// and reads the revocation list from orch.
func TestRender_AHostThatRunsMachinesAloneServesTheAdmissionsPairAndHasNoSignerOfItsOwn(t *testing.T) {
	got := render(t, withHost(t), cluster.Hostd, "naru-4")
	assert.Equal(t, map[string]string{
		"mvm-hostd.env": "MVM_HOSTD_ARGS=--listen=0.0.0.0:7443 --advertise=192.168.0.34:7443 --host-id=naru-4" +
			" --admitted-pair --client-ca=/etc/mvmd/hostd/client-ca.crt" +
			" --host-file=/etc/mvmd/hostd/host.json" +
			" --orch-url=https://192.168.0.31:7500 --orch-ca-sha256=" + pin + " --enroll-key-file=/etc/mvmd/hostd/enroll.key" +
			" --revocation-public-key=/etc/mvmd/hostd/revocation.pub" +
			" --management-prefix=192.168.0.0/24 --egress-interface=eth0 --machine-gateway=10.77.4.1" +
			" --forbidden-prefix=192.168.0.0/24 --forbidden-prefix=fd00:1::/64\n",
		"hostd/host.json": `{"labels":{"pool":"bots"},"region":"aurora"}` + "\n",
	}, got)
	for _, unit := range []cluster.Unit{cluster.Signer, cluster.Orchd} {
		_, err := withHost(t).Render(unit, "naru-4", "")
		assert.ErrorContains(t, err, "runs Machines alone", unit)
	}
}

// A host that runs Machines alone is checked with the members: its name, address and prefix may be
// no other's, and it does not count toward etcd's odd number.
func TestRead_AHostThatRunsMachinesAloneIsCheckedWithTheMembers(t *testing.T) {
	for name, host := range map[string]string{
		"a member's name":    `{"name": "naru-1", "address": "192.168.0.34", "machinePrefix": "10.77.4.0/24"}`,
		"a member's address": `{"name": "naru-4", "address": "192.168.0.33", "machinePrefix": "10.77.4.0/24"}`,
		"a member's prefix":  `{"name": "naru-4", "address": "192.168.0.34", "machinePrefix": "10.77.3.0/24"}`,
	} {
		s := strings.Replace(three, `"managementPrefix"`, `"hosts": [`+host+`], "managementPrefix"`, 1)
		_, err := cluster.Read(strings.NewReader(s))
		assert.ErrorContains(t, err, "hosts[0]", name)
	}
	assert.Len(t, withHost(t).Members, 3)
}
