//go:build qemu_real

package tests_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/tooling/qemu/internal/fixture"
	"github.com/garamsh/naru/tooling/qemu/internal/node"
	"github.com/garamsh/naru/tooling/qemu/internal/seed"
)

// The fleet is the control hosts and the hosts of the multi-host scenarios (docs/architecture/naru/image.md,
// "Fleets"): control Nodes 1..controls run the signer and orchd, the Nodes after them run naru-hostd,
// and every Node is on the QEMU multicast network at 10.78.0.<n>. The scenarios drive the product the
// way an operator does: the keys are throwaway ones the test makes with naructl, the root certificate
// and the revocation key are read from the signer's console, orch's pair is issued by root through the
// signer's socket, and the hosts enroll with an enrollment key and are admitted with the pairing code
// their console shows.

// The ports of the fleet's services.
const (
	orchPort       = "7500"
	orchPeerPort   = "7501"
	orchClientPort = "7502"
	signerPeerPort = node.SignerPeerPort
)

// metricsPorts are the fixed ports of init, naru-hostd, naru-orchd and naru-signer.
var metricsPorts = []string{"9100", "9101", "9102", "9103"}

// The management prefix of the QEMU network, which every host's spec.host.network names.
const managementPrefix = "10.78.0.0/24"

var (
	nftProbe = path.Join(fixture.GuestRoot, "bin/naru-nftprobe")
	keyProbe = path.Join(fixture.GuestRoot, "bin/naru-keyprobe")
)

// defaultNodeMiB is the memory a Node needs to unpack the image's initramfs (Config.MemoryMiB).
const defaultNodeMiB = 3072

type fleetOpts struct {
	controls, hosts int
	// vmMiB is the memory the microVMs placed on one host may take at once, added to the default the host
	// needs to boot.
	vmMiB int
	// vmCPUs is the virtual CPUs of a host, which orch's placement counts against the microVMs' CPUs;
	// 0 is the Node's default of 2.
	vmCPUs int
	// capture records the shared network at every Node.
	capture bool
	// upgradable has every Node boot a disk of its own that it may write, so that an upgrade can stage
	// its trial slot, and the control Nodes name the naru-orch extension without its digest, so that
	// init takes the image built for the version it runs (naru ADR 0084).
	upgradable bool
	// pinned keeps the digest of the naru-orch entry of an upgradable fleet's control Nodes, which no
	// revision is stored for: the base the Node runs as revision 0 names the image it was built with.
	pinned bool
	// services are added to every Node.
	services []node.ExtraService
	// forward is guest ports of every Node's second NIC to forward from the test host besides orch's and the
	// metrics', which fleet.forward answers with.
	forward []string
	// userData, when set, changes every Node's user-data before it first boots (ClusterSpec.EditUserData):
	// the files the services need from the start.
	userData func(c node.Config, file string) error
	// imageRepository, when set, is the repository the groups' template image is pulled from in place
	// of the registry every Node serves at 127.0.0.1: a host that joined has no registry of its own.
	imageRepository string
	// orchExtra, when set, gives control Node i's spec.orch fields besides the ones this file sets: the
	// seam for what orch's restore adds.
	orchExtra func(i int) map[string]any
	// orchJoin makes control Nodes 2 and up join Node 1's orch with spec.orch.join in place of a static
	// initial cluster, as an image does for a cluster that grows, so each runs naru-orchd with --join,
	// and has Node 1 start alone, its initial cluster itself.
	orchJoin bool
	// harnessHosts boots the hosts from user-data the harness writes, with the probes and the services
	// of services and userData, a second NIC with forwards, and an API pair of the harness's TEST-ONLY
	// host authority (node.ClusterSpec.Hosts), in place of the installation seed every other fleet's
	// hosts boot from (seed_hosts_test.go). A host the seed installs carries nothing of the harness's.
	harnessHosts bool
	// signerHost, with harnessHosts, has node-1 run naru-hostd too, as a Machine host that runs the
	// signer, serving the pair its signer issued.
	signerHost bool
}

type fleet struct {
	t *testing.T
	c *node.Cluster
	// seed is set when the fleet's hosts boot from the installation seed.
	seed *seedHosts
	dir  string
	opts fleetOpts
	pass string
	root person
	rec  recovery
	csrs map[int]string // orch's request of each control Node
	keys map[int]string // and its key
	// rootCert is the first root certificate, PEM, as the signer logged it; revPub the revocation key.
	rootCert, revPub string
	rootCertFile     string
	// orchCA is the orch authority's certificate, PEM, which signs orch's certificate and which the
	// operator reads with `naructl signer ca`; orchCAFile holds it and caSHA is its SHA-256.
	orchCA, orchCAFile, caSHA string
	// orchTrust is the authorities spec.orch.ca holds: the orch authority, which signs the members'
	// certificates, the operator authority, which signs the callers', and the host authority, which signs the hosts'.
	orchTrust string
	// hostAuthority is the signer's host authority, PEM, which signs the certificate of a host that joined
	// and of each control Node; spec.orch.hostCA holds it beside the harness's test-only host authority
	// of the hosts it writes the user-data of.
	hostAuthority string
}

type recovery struct{ key, pub string }

// person is an operator's person file and the serial of the certificate in it.
type person struct {
	file   string
	serial string
}

func (f *fleet) controls() []int { return seq(1, f.opts.controls) }
func (f *fleet) hosts() []int    { return seq(f.opts.controls+1, f.opts.controls+f.opts.hosts) }

func seq(from, to int) []int {
	var s []int
	for i := from; i <= to; i++ {
		s = append(s, i)
	}
	return s
}

func nodeIP(i int) string { return fmt.Sprintf("10.78.0.%d", i) }

func (f *fleet) node(i int) *node.Node {
	if f.seed != nil {
		if nd, ok := f.seed.nodes[i]; ok {
			return nd
		}
	}
	return f.c.Nodes[i-1]
}

// forward is the loopback address of the test host that reaches the guest port of Node i's second NIC,
// or, for a host that joined from a seed, the port on its address through node 1's route.
func (f *fleet) forward(i int, port string) string {
	if f.seed != nil {
		if _, ok := f.seed.nodes[i]; ok {
			return f.routeTo(i, port)
		}
	}
	return f.c.Forwards[f.node(i).Name][port]
}

func (f *fleet) must(res result, what string) string {
	f.t.Helper()
	require.NoError(f.t, res.Err, what+": "+strings.TrimSpace(res.Stderr+res.Stdout))
	return res.Stdout
}

func nrun(args ...string) result {
	r := tool.Run(args...)
	return result{Stdout: r.Stdout, Stderr: r.Stderr, Err: r.Err}
}

func (f *fleet) file(name, content string) string {
	f.t.Helper()
	p := filepath.Join(f.dir, name)
	require.NoError(f.t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func userDataOf(nd *node.Node) string {
	return filepath.Join(filepath.Dir(nd.ConsolePath()), "naru.yaml")
}

// newFleet makes the keys, boots every Node with its first user-data (the signer of the control Nodes
// and spec.host.network of the hosts, with metrics on the second NIC) and has root's certificate read
// from the console of the first signer, so that root can act.
func newFleet(t *testing.T, o fleetOpts) *fleet {
	t.Helper()
	f := &fleet{t: t, dir: t.TempDir(), opts: o, csrs: map[int]string{}, keys: map[int]string{}}
	for _, i := range f.controls() {
		f.keys[i], f.csrs[i] = filepath.Join(f.dir, fmt.Sprintf("orch-%d.key", i)), filepath.Join(f.dir, fmt.Sprintf("orch-%d.csr", i))
		f.must(nrun("orch", "csr", "--name", orchName(i), "--dns", orchName(i)+".naru.test", "--ip", "127.0.0.1,"+nodeIP(i)+","+node.HostNICAddress,
			"--key-out", f.keys[i], "--csr-out", f.csrs[i]), "orch's request")
	}

	// The first control Node's signer runs from the naru-orch extension the data disk stores (naru ADR 0055),
	// and an upgradable fleet names it without its digest, so that init takes the image built for the
	// version it runs (naru ADR 0084).
	extension := ""
	if o.upgradable && !o.pinned {
		extension = fixture.ExtensionName
	}
	forward := append(append([]string{orchPort}, metricsPorts...), o.forward...)
	spec := node.ClusterSpec{
		N: o.controls, GenNode: true, NodeAPI: true, SignerExtension: extension, Capture: o.capture,
		Forward: forward, GenFlags: f.genFlags, ExtraServices: o.services, EditUserData: o.userData,
		WritableDisk: o.upgradable,
	}
	switch {
	case o.hosts > 0 && o.harnessHosts:
		spec.N, spec.Host, spec.Hosts = o.controls+o.hosts, true, f.hosts()
		if o.signerHost {
			spec.Hosts = append([]int{1}, spec.Hosts...)
		}
		spec.HostMemoryMiB, spec.HostCPUs = defaultNodeMiB+o.vmMiB, o.vmCPUs
	case o.hosts > 0:
		// The hosts boot from seeds once orch runs; node 1 serves them the test image and routes the
		// test host to them.
		f.seed = newSeedHosts(t)
		spec.Forward = append(spec.Forward, seedPorts...)
		spec.EditUserData = func(c node.Config, file string) error {
			if o.userData != nil {
				if err := o.userData(c, file); err != nil {
					return err
				}
			}
			if c.Index != 1 {
				return nil
			}
			return f.seed.node1Services(file)
		}
		if f.opts.imageRepository == "" {
			f.opts.imageRepository = seedImageRepository()
		}
	}
	c := start(t, spec)
	f.c = c

	// The cluster read root's certificate, the revocation key and the host authority from the first
	// signer's console, as an operator does, and made root's person file from them (node.Cluster.Bootstrap).
	r := c.Root
	f.pass, f.rec = r.Passphrase, recovery{key: r.RecoveryKey, pub: r.RecoveryPublic}
	f.rootCert, f.revPub, f.rootCertFile = r.Cert, r.RevocationKey, r.CertFile
	block, _ := pem.Decode([]byte(f.rootCert))
	require.NotNil(t, block, "root's certificate is PEM")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	f.root = person{file: r.File, serial: cert.SerialNumber.Text(16)}

	f.readOrchCA()
	return f
}

// viaNode are the flags of a signer command that reaches the first signer through its Node's API as
// the person the command names: the host authority the Node's certificate chains to and its address.
func (f *fleet) viaNode() []string {
	return []string{"--host-ca", f.c.Root.HostCA, "--endpoint", f.c.API.Addr}
}

// readOrchCA reads the authorities' certificates from the first signer with `naructl signer ca`,
// through the Node API's /v1/signer route as the admin, as an operator reads them.
func (f *fleet) readOrchCA() {
	var out string
	eventually(f.t, "the first signer answers `naructl signer ca` through the Node API", func() bool {
		r := nrun(append([]string{"signer", "ca"}, f.c.API.Admin.Args()...)...)
		out = r.Stdout
		return r.Err == nil
	})
	// The authorities come in the order orch, operator, host, each after its comment line.
	var certs []*x509.Certificate
	for rest := []byte(out); ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(f.t, err, "an authority's certificate is PEM")
		certs = append(certs, cert)
	}
	require.Len(f.t, certs, 3, "the orch, operator and host authorities")
	orch, operator, host := certs[0], certs[1], certs[2]
	f.orchCA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: orch.Raw}))
	f.hostAuthority = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: host.Raw}))
	f.orchTrust = f.orchCA + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: operator.Raw})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: host.Raw}))
	f.orchCAFile = f.file("orch-ca.pem", f.orchCA)
	sum := sha256.Sum256(orch.RawSubjectPublicKeyInfo)
	f.caSHA = hex.EncodeToString(sum[:])
	// `naructl orch ca` prints the same certificate and the key pin a seed carries (naru ADR 0122).
	only := f.must(nrun(append([]string{"orch", "ca"}, f.c.API.Admin.Args()...)...), "orch ca")
	require.Equal(f.t, "# orch authority, key SHA-256 "+f.caSHA+"\n"+f.orchCA, only)
}

func orchName(i int) string { return fmt.Sprintf("orch-%d", i) }

func (f *fleet) personOf(name, key, certFile string, cert *x509.Certificate) person {
	out := filepath.Join(f.dir, name+".person")
	f.must(nrun("operator", "person", "--key", key, "--cert", certFile, "--passphrase-file", f.pass, "--out", out), "person file of "+name)
	return person{file: out, serial: cert.SerialNumber.Text(16)}
}

// genFlags is ClusterSpec.GenFlags: gen node's flags for the metrics, for the signer of the control
// Nodes (the first one bootstraps, the others are replicas that make their join key) and for the
// host's network.
func (f *fleet) genFlags(c node.Config) []string {
	flags := []string{"--metrics-listen", node.HostNICAddress}
	if c.Index > f.opts.controls {
		flags = append(flags, "--host-management-prefix", managementPrefix, "--host-egress-interface", "eth0", "--host-tunnel-port", "51820")
		// mvmd masquerades a Machine's traffic that leaves the Node, which the tunnel's peer refuses as a
		// source it does not hold: another host's Machine prefix keeps the source address.
		for _, h := range f.hosts() {
			if h != c.Index {
				flags = append(flags, "--no-masquerade", fmt.Sprintf("10.77.%d.0/24", h))
			}
		}
		return flags
	}
	// The first control Node's signer is the cluster's (node.ClusterSpec.NodeAPI). The others are
	// replicas, which run from the naru-orch extension the data disk stores (naru ADR 0055) and make their
	// join key at their first start.
	if c.Index == 1 {
		return flags
	}
	extension := fixture.ExtensionName + "=" + inputs.Extension.SHA256
	if f.opts.upgradable && !f.opts.pinned {
		extension = fixture.ExtensionName
	}
	return append(flags, "--extension", extension, "--signer", "--signer-peer-listen", nodeIP(c.Index)+":"+signerPeerPort,
		"--signer-peer-name", nodeIP(c.Index), "--signer-peer-name", fmt.Sprintf("node-%d", c.Index), "--signer-replica")
}

// edit changes Node i's user-data and boots it again with it: the operator's edit of the spec in the
// hypervisor's console and a restart, which stands in for naructl apply on a Node whose Node API the
// harness does not forward.
func (f *fleet) edit(i int, change func(file string) error) {
	f.t.Helper()
	nd := f.node(i)
	file := userDataOf(nd)
	require.NoError(f.t, change(file))
	ud, err := os.ReadFile(file)
	require.NoError(f.t, err)
	nc, err := os.ReadFile(filepath.Join(filepath.Dir(file), "network-config"))
	require.NoError(f.t, err)
	require.NoError(f.t, nd.ReplaceUserData(ud, nc))
	require.NoError(f.t, nd.Reboot())
}

var base64Token = regexp.MustCompile(`[A-Za-z0-9+/=]{40,}`)

// joinKeyOn is the public join key a replica signer logged on its first boot: the longest base64
// token of the console line that names a join key and of the line after it, where the key is printed.
func joinKeyOn(console string) string {
	lines := strings.Split(console, "\n")
	best := ""
	for i, line := range lines {
		low := strings.ToLower(line)
		if !strings.Contains(low, "join") || !strings.Contains(low, "key") {
			continue
		}
		// naru-signer join-key prints a line that names the key and the key on the line after it.
		for _, l := range lines[i:min(i+2, len(lines))] {
			for _, tok := range base64Token.FindAllString(l, -1) {
				if len(tok) > len(best) {
					best = tok
				}
			}
		}
	}
	return best
}

// orchSpec is spec.orch of control Node i in a cluster of the members (lib/init/config's Orch): root's
// certificate for its pair, the authority, the revocation key and the recovery key's public half. Its
// private key is the spec.files entry orchKeyFile makes.
func (f *fleet) orchSpec(i int, members []int, state string, crt string) map[string]any {
	cluster := map[string]string{}
	if f.opts.orchJoin && i == 1 {
		members = []int{1}
	}
	for _, m := range members {
		cluster[orchName(m)] = "https://" + nodeIP(m) + ":" + orchPeerPort
	}
	recPub, err := os.ReadFile(f.rec.pub)
	require.NoError(f.t, err)
	spec := map[string]any{
		"name": orchName(i), "peerURL": "https://" + nodeIP(i) + ":" + orchPeerPort, "clientURL": "https://" + nodeIP(i) + ":" + orchClientPort,
		"initialCluster": cluster, "initialClusterState": state, "listen": "0.0.0.0:" + orchPort,
		"sans": []string{"127.0.0.1", nodeIP(i), node.HostNICAddress}, "certificate": crt + f.orchCA, "ca": f.orchTrust,
		"revocationPublicKey": f.revPub, "recoveryPublicKey": string(recPub), "hostCA": f.hostCAs(),
	}
	if f.opts.orchJoin && i > 1 {
		delete(spec, "initialCluster")
		spec["initialClusterState"] = "existing"
		spec["join"] = "https://" + nodeIP(1) + ":" + orchClientPort
	}
	if f.opts.orchExtra != nil {
		maps.Copy(spec, f.opts.orchExtra(i))
	}
	return spec
}

// hostCAs is spec.orch.hostCA: the signer's host authority, which the control Nodes' and the joined
// hosts' certificates chain to, and the harness's test-only host authority of the hosts whose user-data
// it writes, when the fleet has such hosts.
func (f *fleet) hostCAs() string {
	if f.c.HostCA == "" {
		return f.hostAuthority
	}
	b, err := os.ReadFile(f.c.HostCA)
	require.NoError(f.t, err)
	return strings.TrimSuffix(string(b), "\n") + "\n" + f.hostAuthority
}

// orchKeyFile is the spec.files entry that carries orch's private key of control Node i, owned by orch's user.
func (f *fleet) orchKeyFile(i int) map[string]any {
	key, err := os.ReadFile(f.keys[i])
	require.NoError(f.t, err)
	return map[string]any{"path": "/run/naru-orchd/orch.key", "mode": "0600", "content": string(key), "owner": map[string]any{"uid": 6002, "gid": 6002}}
}

// issueOrch has root issue orch's certificate for control Node i through the first signer's socket.
func (f *fleet) issueOrch(i int) string {
	out := filepath.Join(f.dir, orchName(i)+".crt")
	eventually(f.t, "root has the signer issue "+orchName(i)+"'s certificate", func() bool {
		return nrun("orch", "issue", "--admin", f.root.file, "--passphrase-file", f.pass, "--csr", f.csrs[i], "--name", orchName(i), "--host-ca", f.c.Root.HostCA, "--endpoint", f.c.API.Addr, "--out", out).Err == nil
	})
	b, err := os.ReadFile(out)
	require.NoError(f.t, err)
	return string(b)
}

// authorise has root authorise the signer of replica Node i from the join key its first boot logged,
// and returns the authorisation text. The host ID is the Node's metadata.name, "naru-" and the harness's
// name, which `naru-signer join` presents and the bundle is sealed to.
func (f *fleet) authorise(i int) string {
	nd := f.node(i)
	eventually(f.t, nd.Name+"'s signer logs its join key", func() bool { return joinKeyOn(nd.Console()) != "" })
	jk := f.file(fmt.Sprintf("join-%d.key", i), joinKeyOn(nd.Console())+"\n")
	out := filepath.Join(f.dir, fmt.Sprintf("authorisation-%d", i))
	f.must(nrun("signer", "authorise-replica", "--admin", f.root.file, "--passphrase-file", f.pass, "--host-id", "naru-"+nd.Name, "--join-key", jk, "--out", out), "authorise "+nd.Name)
	b, err := os.ReadFile(out)
	require.NoError(f.t, err)
	return string(b)
}

// joinSigner is the patch that has the signer of replica Node i join the first one.
func (f *fleet) joinSigner(file string, authorisation string) error {
	return seed.Set(file, map[string]any{"peer": nodeIP(1) + ":" + signerPeerPort, "peerCA": f.orchCA, "authorisation": authorisation}, "spec", "signer", "replica", "join")
}

// startOrch has the replica signers join the first signer, and starts orchd on every control Node as
// one cluster of the members.
func (f *fleet) startOrch() {
	members := f.controls()
	auth := map[int]string{}
	for _, i := range members[1:] {
		auth[i] = f.authorise(i)
	}
	for _, i := range members {
		crt := f.issueOrch(i)
		f.edit(i, func(file string) error {
			if i > 1 {
				if err := f.joinSigner(file, auth[i]); err != nil {
					return err
				}
			}
			if err := seed.Append(file, f.orchKeyFile(i), "spec", "files"); err != nil {
				return err
			}
			return seed.Set(file, f.orchSpec(i, members, "new", crt), "spec", "orch")
		})
	}
	var last string
	f.t.Cleanup(func() {
		if f.t.Failed() {
			f.t.Log("the last answer of orch: " + last)
		}
	})
	eventually(f.t, "orch answers root on every control Node", func() bool {
		for _, i := range members {
			if r := f.orchAs(f.root, i, "host", "pending"); r.Err != nil {
				last = fmt.Sprintf("control Node %d: %v: %s", i, r.Err, strings.TrimSpace(r.Stderr))
				return false
			}
		}
		return true
	})
}

var leadingLine = regexp.MustCompile(`"time":"([^"]+)"[^\n]*"msg":"leading","member":"([^"]+)"`)

// leader is the number of the control Node among alive whose console shows the latest "leading" line
// of its own member: orchd logs it when its member starts to lead. It is 0 when none does.
func (f *fleet) leader(alive []int) int {
	consoles := make(map[int]string, len(alive))
	for _, i := range alive {
		consoles[i] = f.node(i).Console()
	}
	return latestLeader(consoles)
}

// latestLeader is the control Node of consoles whose own member's "leading" line is the latest by the
// time on the line. Its place in the console says nothing: consoles of different lengths share no
// offsets, and init's re-print repeats old lines after newer ones.
func latestLeader(consoles map[int]string) int {
	best, bestAt := 0, time.Time{}
	for i, cons := range consoles {
		for _, m := range leadingLine.FindAllStringSubmatch(cons, -1) {
			at, err := time.Parse(time.RFC3339Nano, m[1])
			if err == nil && m[2] == orchName(i) && at.After(bestAt) {
				best, bestAt = i, at
			}
		}
	}
	return best
}

func TestLatestLeader_GoesByTheTimeOnTheLineNotItsPlaceInTheConsole(t *testing.T) {
	leading := func(at, member string) string {
		return `{"time":"2026-11-29T` + at + `Z","level":"INFO","msg":"leading","member":"` + member + `"}` + "\n"
	}
	// orch-2 led while orch-1 was out; orch-1 leads since it rejoined. Node 2's console is the longer one
	// and its re-print repeats its old line after orch-1's.
	consoles := map[int]string{
		1: "boot\n" + leading("05:24:37.858520307", "orch-1"),
		2: strings.Repeat("a warning\n", 50) + leading("05:22:39.950237753", "orch-2") + strings.Repeat("a warning\n", 50) +
			"NARU-LOG-BEGIN seq=3 lines=1 dropped=0\n" + leading("05:22:39.950237753", "orch-2") + "NARU-LOG-END seq=3\n",
	}

	require.Equal(t, 1, latestLeader(consoles))
	require.Equal(t, 0, latestLeader(map[int]string{3: leading("05:24:37.858520307", "orch-1")}), "a console's line for another member is no lead of its own")
}

// operator has root add an operator of the role, and returns its person file.
func (f *fleet) operator(name, role string) person {
	key, csr, crt := filepath.Join(f.dir, name+".key"), filepath.Join(f.dir, name+".csr"), filepath.Join(f.dir, name+".crt")
	f.must(nrun("operator", "request", "--name", name, "--key-out", key, "--csr-out", csr), name+"'s request")
	f.must(nrun("operator", "add", "--admin", f.root.file, "--passphrase-file", f.pass, "--csr", csr, "--name", name, "--role", role, "--host-ca", f.c.Root.HostCA, "--endpoint", f.c.API.Addr, "--out", crt), "add "+name)
	b, err := os.ReadFile(crt)
	require.NoError(f.t, err)
	block, _ := pem.Decode(b)
	require.NotNil(f.t, block, name+"'s certificate is PEM")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(f.t, err)
	return f.personOf(name, key, crt, cert)
}

var (
	pairingCode = regexp.MustCompile(`waits for admission, pairing code (\S+)`)
	secretLine  = regexp.MustCompile(`(?m)^secret\s+(\S+)`)
)

// hostClientCA is the file of naru-hostd's trust of its clients: the host authority's certificate, then
// the authorities orch trusts its callers by (spec.orch.ca), which is what orch gives a host that joined
// from a seed as its client trust: orch's own, and the operator authority the signer's people are
// issued under (naru ADR 0080). The signer's root is made after the Nodes' first boot, so enroll sets it.
const hostClientCA = "/run/naru-hostd/client-ca.crt"

// enroll has host Node i enroll with the enrollment key: its spec.host.orch carries orch's address, the
// authority's SHA-256 and the key, naru-hostd trusts the orch authority for orch's own certificate, and
// spec.host.revocationPublicKey is the signer's, which gen node's --host-revocation-public-key writes when
// the key exists at generation (naru ADR 0062).
// It returns the pairing code the host's console shows.
func (f *fleet) enroll(i int, key string) string {
	if f.seed != nil {
		return f.joinFromSeed(i, key)
	}
	hostCA, err := os.ReadFile(f.c.HostCA)
	require.NoError(f.t, err)
	f.edit(i, func(file string) error {
		if err := seed.SetFile(file, hostClientCA, strings.TrimSuffix(string(hostCA), "\n")+"\n"+f.orchTrust); err != nil {
			return err
		}
		if err := seed.Set(file, f.revPub, "spec", "host", "revocationPublicKey"); err != nil {
			return err
		}
		return seed.Set(file, map[string]any{"url": "https://" + nodeIP(1) + ":" + orchPort, "caSHA256": f.caSHA, "enrollKey": key}, "spec", "host", "orch")
	})
	nd := f.node(i)
	eventually(f.t, nd.Name+" shows a pairing code", func() bool { return pairingCode.MatchString(nd.Console()) })
	all := pairingCode.FindAllStringSubmatch(nd.Console(), -1)
	return all[len(all)-1][1]
}

// enrollmentKey has root make an enrollment key and returns its secret: one host enrolls with it
// (naru ADR 0121).
func (f *fleet) enrollmentKey() string {
	out := f.must(f.orch("enroll-key", "create"), "enroll-key create")
	m := secretLine.FindStringSubmatch(out)
	require.NotNil(f.t, m, out)
	return m[1]
}

// hostID is the ID of the pending host that shows the code, from `naructl host pending`.
func (f *fleet) hostID(code string) string {
	var id string
	eventually(f.t, "orch lists the host with the code pending", func() bool {
		r := f.orch("host", "pending")
		for line := range strings.SplitSeq(r.Stdout, "\n") {
			if fs := strings.Fields(line); len(fs) > 1 && fs[1] == code {
				id = fs[0]
				return true
			}
		}
		return false
	})
	return id
}

// admit has root admit the host that shows the code, with its region and labels (key=value).
func (f *fleet) admit(code, region string, labels ...string) string {
	id := f.hostID(code)
	args := []string{"host", "admit", id, "--code", code, "--region", region}
	for _, l := range labels {
		args = append(args, "--label", l)
	}
	f.must(f.orch(args...), "admit "+id)
	if f.seed != nil {
		if i, ok := f.seed.codes[code]; ok {
			f.joined(i, id)
		}
	}
	return id
}

// enrollAndAdmit takes every host Node through the enrollment and the admission, in the region with
// the labels, and returns the host IDs by Node number once each host says it was admitted.
func (f *fleet) enrollAndAdmit(region string, labels ...string) map[int]string {
	ids := map[int]string{}
	for _, i := range f.hosts() {
		ids[i] = f.admit(f.enroll(i, f.enrollmentKey()), region, labels...)
	}
	for _, i := range f.hosts() {
		if f.seed != nil {
			continue // admit waited for the joined host to report to orch
		}
		nd := f.node(i)
		require.NoError(f.t, nd.WaitFor(context.Background(), bootTimeout, "admitted"), nd.Name+" is admitted")
	}
	return ids
}

func (f *fleet) orchURL(i int) string { return "https://" + f.forward(i, orchPort) }

// orchAs runs naructl as the person against the orch of control Node i.
func (f *fleet) orchAs(p person, i int, args ...string) result {
	return nrun(append(append([]string{}, args...), "--orch-url", f.orchURL(i), "--orch-ca", f.orchCAFile, "--identity", p.file, "--passphrase-file", f.pass)...)
}

func (f *fleet) orch(args ...string) result { return f.orchAs(f.root, 1, args...) }
