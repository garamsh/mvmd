//go:build qemu_real

package tests_test

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
	"github.com/garamsh/mvmd/tooling/qemu/internal/node"
	"github.com/garamsh/mvmd/tooling/qemu/internal/seed"
)

// The fleet is the control Nodes of the TestNode_ scenarios that need orch beside the Node they test
// (the upgrade and reset scenarios): control Nodes 1..controls run the signer and orchd from the image,
// on the QEMU multicast network at 10.78.0.<n>. The keys are throwaway ones the test makes with mvmctl,
// the root certificate and the revocation key are read from the signer's console, and orch's pair is
// issued by root through the signer's socket. The TestFleet_ scenarios run on package hosts instead
// (tooling/qemu/fleet); this harness goes with the image (#867).

// The ports of the fleet's services.
const (
	orchPort       = "7500"
	orchPeerPort   = "7501"
	orchClientPort = "7502"
	signerPeerPort = node.SignerPeerPort
)

// metricsPorts are the fixed ports of init, mvm-hostd, mvm-orchd and mvm-signer.
var metricsPorts = []string{"9100", "9101", "9102", "9103"}

// The management prefix of the QEMU network, which every host's spec.host.network names.
const managementPrefix = "10.78.0.0/24"

// defaultNodeMiB is the memory a Node needs to unpack the image's initramfs (Config.MemoryMiB).
const defaultNodeMiB = 3072

type fleetOpts struct {
	controls int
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
}

type fleet struct {
	t    *testing.T
	c    *node.Cluster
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
	// operator reads with `mvmctl signer ca`; orchCAFile holds it and caSHA is its SHA-256.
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

func seq(from, to int) []int {
	var s []int
	for i := from; i <= to; i++ {
		s = append(s, i)
	}
	return s
}

func nodeIP(i int) string { return fmt.Sprintf("10.78.0.%d", i) }

func (f *fleet) node(i int) *node.Node { return f.c.Nodes[i-1] }

// forward is the loopback address of the test host that reaches the guest port of Node i's second NIC.
func (f *fleet) forward(i int, port string) string {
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
		N: o.controls, GenNode: true, NodeAPI: true, SignerExtension: extension,
		Forward: forward, GenFlags: f.genFlags, ExtraServices: o.services, EditUserData: o.userData,
		WritableDisk: o.upgradable,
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

// readOrchCA reads the authorities' certificates from the first signer with `mvmctl signer ca`,
// through the Node API's /v1/signer route as the admin, as an operator reads them.
func (f *fleet) readOrchCA() {
	var out string
	eventually(f.t, "the first signer answers `mvmctl signer ca` through the Node API", func() bool {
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
	// `mvmctl orch ca` prints the same certificate and the key pin a seed carries (naru ADR 0122).
	only := f.must(nrun(append([]string{"orch", "ca"}, f.c.API.Admin.Args()...)...), "orch ca")
	require.Equal(f.t, "# orch authority, key SHA-256 "+f.caSHA+"\n"+f.orchCA, only)
}

func orchName(i int) string { return fmt.Sprintf("orch-%d", i) }

// genFlags is ClusterSpec.GenFlags: gen node's flags for the metrics and for the signer of the control
// Nodes (the first one bootstraps, the others are replicas that make their join key).
func (f *fleet) genFlags(c node.Config) []string {
	flags := []string{"--metrics-listen", node.HostNICAddress}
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
// hypervisor's console and a restart, which stands in for mvmctl apply on a Node whose Node API the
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
		// mvm-signer join-key prints a line that names the key and the key on the line after it.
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
	for _, m := range members {
		cluster[orchName(m)] = "https://" + nodeIP(m) + ":" + orchPeerPort
	}
	recPub, err := os.ReadFile(f.rec.pub)
	require.NoError(f.t, err)
	spec := map[string]any{
		"name": orchName(i), "peerURL": "https://" + nodeIP(i) + ":" + orchPeerPort, "clientURL": "https://" + nodeIP(i) + ":" + orchClientPort,
		"initialCluster": cluster, "initialClusterState": state, "listen": "0.0.0.0:" + orchPort,
		"sans": []string{"127.0.0.1", nodeIP(i), node.HostNICAddress}, "certificate": crt + f.orchCA, "ca": f.orchTrust,
		"revocationPublicKey": f.revPub, "recoveryPublicKey": string(recPub), "hostCA": f.hostAuthority,
	}
	return spec
}

// orchKeyFile is the spec.files entry that carries orch's private key of control Node i, owned by orch's user.
func (f *fleet) orchKeyFile(i int) map[string]any {
	key, err := os.ReadFile(f.keys[i])
	require.NoError(f.t, err)
	return map[string]any{"path": "/run/mvm-orchd/orch.key", "mode": "0600", "content": string(key), "owner": map[string]any{"uid": 6002, "gid": 6002}}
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
// name, which `mvm-signer join` presents and the bundle is sealed to.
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

// secretLine is the line of `mvmctl enroll-key create` that holds the key's secret.
var secretLine = regexp.MustCompile(`(?m)^secret\s+(\S+)`)

// hostID is the ID of the pending host that shows the code, from `mvmctl host pending`.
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
	return id
}

func (f *fleet) orchURL(i int) string { return "https://" + f.forward(i, orchPort) }

// orchAs runs mvmctl as the person against the orch of control Node i.
func (f *fleet) orchAs(p person, i int, args ...string) result {
	return nrun(append(append([]string{}, args...), "--orch-url", f.orchURL(i), "--orch-ca", f.orchCAFile, "--identity", p.file, "--passphrase-file", f.pass)...)
}

func (f *fleet) orch(args ...string) result { return f.orchAs(f.root, 1, args...) }

// get is a request to the orch of control Node i as root, over mutual TLS: the status and the body.
// Root's key is in its person file only (mvmctl operator person removes the plain key), so the
// request opens the file with the fleet's passphrase.
func (f *fleet) get(i int, method, path string) (int, []byte) {
	f.t.Helper()
	enc, err := os.ReadFile(f.root.file)
	require.NoError(f.t, err)
	pass, err := os.ReadFile(f.pass)
	require.NoError(f.t, err)
	p, err := identity.DecryptPerson(strings.TrimSpace(string(pass)), enc)
	require.NoError(f.t, err)
	pair := tls.Certificate{Certificate: [][]byte{p.Cert.Raw}, PrivateKey: p.Key}
	pool := x509.NewCertPool()
	require.True(f.t, pool.AppendCertsFromPEM([]byte(f.orchCA)))
	cl := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{pair}, RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	req, err := http.NewRequest(method, f.orchURL(i)+path, nil)
	require.NoError(f.t, err)
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

type hostJSON struct {
	ID       string            `json:"id"`
	Region   string            `json:"region"`
	Labels   map[string]string `json:"labels"`
	LastSeen time.Time         `json:"lastSeen"`
	// MachinePrefix is the prefix orch allocated to a host that joined from a seed.
	MachinePrefix string `json:"machinePrefix"`
	// MeshAddress is the address of the profile's mesh pool orch gave the host.
	MeshAddress string `json:"meshAddress"`
}

func (f *fleet) hostList(i int) []hostJSON {
	code, b := f.get(i, http.MethodGet, "/v1/hosts")
	if code != http.StatusOK {
		return nil
	}
	var hs []hostJSON
	_ = json.Unmarshal(b, &hs)
	return hs
}
