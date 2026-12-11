//go:build qemu_real

package tests_test

import (
	"fmt"
	"net"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/wire"
	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
	"github.com/garamsh/mvmd/tooling/qemu/internal/node"
	"github.com/garamsh/mvmd/tooling/qemu/internal/route"
	"github.com/garamsh/mvmd/tooling/qemu/internal/seed"
)

// A fleet's hosts boot from the installation seed, as a machine installed from the release does
// (docs/operations/naru/first-hosts.md, naru ADR 0058, 0059): each from a seed of its own, with an enrollment key
// that enrolls one host, a blank data disk and a DHCP lease, and orch builds its configuration from
// the host profile. A fleet with harnessHosts boots its hosts from user-data the harness writes
// instead, for the scenarios whose hosts carry the harness's probes (fleetOpts.harnessHosts).
//
// A host that joined has nothing of the harness's: node 1 serves it the test image from its registry,
// and routes the test host's connections to the hosts' addresses on the management network, which the
// test host does not reach (seedPorts).

// seedRegistryPort is where node 1 serves the image the joined hosts pull: a host that joined has a
// blank data disk, so it has no registry of its own with the test image.
const seedRegistryPort = joinRegistryPort

// seedRoutePort is the port of node 1's second NIC where the route to the management network listens.
const seedRoutePort = "7481"

// seedHosts is what the hosts of a fleet that boots them from seeds share: the files node 1's registry
// serves with, whether the host profile is set, and each joined host.
type seedHosts struct {
	certs   fixture.Certs
	profile bool
	dhcp    bool
	// nodes is each joined host by its Node number, codes the Node number of each pairing code its
	// console showed, and ids each one's host ID once admitted.
	nodes map[int]*node.Node
	codes map[string]int
	ids   map[int]string
	// firstBoot is each joined host's console of the boot it was admitted in, which ends in a reboot.
	firstBoot map[int]string
	// routes is each loopback address that reaches a joined host's port, by "address:port".
	routes map[string]string
	apis   map[int]*node.HostAPI
}

// seedPorts are the guest ports of node 1's second NIC a fleet with joined hosts forwards: the route.
var seedPorts = []string{seedRoutePort}

// newSeedHosts makes the registry's certificate for node 1's address.
func newSeedHosts(t *testing.T) *seedHosts {
	t.Helper()
	certs, err := fixture.ServerCerts(net.ParseIP(nodeIP(1)))
	require.NoError(t, err)
	return &seedHosts{certs: certs, nodes: map[int]*node.Node{}, codes: map[string]int{}, ids: map[int]string{}, firstBoot: map[int]string{}, routes: map[string]string{}, apis: map[int]*node.HostAPI{}}
}

// node1Services adds to node 1's user-data the registry the joined hosts pull the test image from, and
// the route to the management network, with the registry's certificate and key.
func (s *seedHosts) node1Services(file string) error {
	if err := seed.Append(file, map[string]any{"path": harnessRegistry + ".crt", "content": string(s.certs.Cert)}, "spec", "files"); err != nil {
		return err
	}
	if err := seed.Append(file, map[string]any{"path": harnessRegistry + ".key", "mode": "0600", "content": string(s.certs.Key)}, "spec", "files"); err != nil {
		return err
	}
	if err := seed.Append(file, map[string]any{
		"name": "naru412-seedregistry", "binary": path.Join(fixture.GuestRoot, "bin/naru-registry"),
		"args": []string{"-listen", nodeIP(1) + ":" + seedRegistryPort, "-dir", path.Join(fixture.GuestRoot, "registry"),
			"-cert", harnessRegistry + ".crt", "-key", harnessRegistry + ".key"},
	}, "spec", "services"); err != nil {
		return err
	}
	// The joined hosts are on the Nodes' network only, which the test host does not reach: node 1 routes
	// the test host's connections to the management network, and to nothing else.
	return seed.Append(file, map[string]any{
		"name": "naru412-seedroute", "binary": path.Join(fixture.GuestRoot, "bin/naru-mvmroute"),
		"args": []string{"--listen", node.HostNICAddress + ":" + seedRoutePort, "--prefix", managementPrefix},
	}, "spec", "services")
}

// seedImageRepository is the repository of the test image node 1's registry serves the joined hosts.
func seedImageRepository() string { return nodeIP(1) + ":" + seedRegistryPort + "/test/entry" }

// setProfile sets the host profile orch builds each joined host's configuration from, once: the
// Firecracker the image carries, the pool each host's Machine prefix is taken from, node 1's registry,
// the management network, and the metrics on every address.
func (f *fleet) setProfile() {
	s := f.seed
	if s.profile {
		return
	}
	orchURL := "https://" + nodeIP(1) + ":" + orchPort
	profile := filepath.Join(f.dir, "host-profile.yaml")
	f.must(nrun("gen", "host-profile", "--firecracker-sha256", inputs.FirecrackerSHA256,
		"--machine-pool", "10.77.0.0/16", "--orch-url", orchURL, "--orch-ca-sha256", f.caSHA,
		"--registry", "host="+nodeIP(1)+":"+seedRegistryPort+",ca="+f.file("registry-ca.pem", string(s.certs.CA)),
		"--host-management-prefix", managementPrefix, "--host-egress-interface", "eth0", "--host-tunnel-port", "51820",
		"--metrics-listen", "0.0.0.0", "--out", profile), "gen host-profile")
	f.must(f.orch("host", "profile", "set", "-f", profile), "host profile set")
	s.profile = true
}

// installSeed writes the seed a host boots with the enrollment key's secret, and returns its path.
func (f *fleet) installSeed(name, secret string) string {
	iso := filepath.Join(f.dir, name+".iso")
	f.must(nrun("host", "install-seed", "--orch-url", "https://"+nodeIP(1)+":"+orchPort, "--orch-ca-sha256", f.caSHA,
		"--enroll-key", f.file(name+".key", secret+"\n"), "--out", iso), "host install-seed")
	return iso
}

// joinFromSeed boots host Node i from a seed of its own with the enrollment key and returns the pairing
// code its console shows: the seed path of fleet.enroll.
func (f *fleet) joinFromSeed(i int, key string) string {
	s := f.seed
	f.setProfile()
	if !s.dhcp {
		f.serveDHCP(f.seedTotal(), f.hosts()...)
		s.dhcp = true
	}
	nd := f.bootFromSeed(f.installSeed(fmt.Sprintf("seed-%d", i), key), i, f.seedTotal())
	s.nodes[i] = nd
	eventually(f.t, nd.Name+" shows a pairing code", func() bool { return pairingCode.MatchString(nd.Console()) })
	all := pairingCode.FindAllStringSubmatch(nd.Console(), -1)
	code := all[len(all)-1][1]
	s.codes[code] = i
	return code
}

// seedTotal is the number of Nodes the fleet's network numbers: the control Nodes and the hosts.
func (f *fleet) seedTotal() int { return f.opts.controls + f.opts.hosts }

// joined waits, once root admitted host Node i as id, for the host to apply the configuration orch built,
// boot again with it as a join ends (naru ADR 0058), and report to orch.
func (f *fleet) joined(i int, id string) {
	nd := f.seed.nodes[i]
	require.NoError(f.t, nd.WaitFor(f.t.Context(), bootTimeout, joinApplied), nd.Name+" applied its configuration")
	f.seed.firstBoot[i] = nd.Console()
	awaitRestarting(f.t, nd, nd.Name+" reports to orch with its admission certificate", func() bool {
		if !strings.Contains(nd.Console(), "naru-hostd serving") {
			return false
		}
		for _, h := range f.hostList(1) {
			if h.ID == id {
				return !h.LastSeen.IsZero()
			}
		}
		return false
	})
	f.seed.ids[i] = id
}

// routeTo is a loopback address that reaches port of host Node i through node 1's route.
func (f *fleet) routeTo(i int, port string) string {
	s := f.seed
	target := net.JoinHostPort(nodeIP(i), port)
	if addr, ok := s.routes[target]; ok {
		return addr
	}
	addr, stop, err := route.Forward(f.t.Context(), f.c.Forwards[f.c.Nodes[0].Name][seedRoutePort], target)
	require.NoError(f.t, err)
	f.t.Cleanup(stop)
	s.routes[target] = addr
	return addr
}

// joinedAPI is the host API of joined host Node i through node 1's route: the host serves the
// certificate its admission issued under the signer's host authority, for its host ID.
func (f *fleet) joinedAPI(i int) *node.HostAPI {
	s := f.seed
	if h, ok := s.apis[i]; ok {
		return h
	}
	id, ok := s.ids[i]
	require.True(f.t, ok, "host Node %d is not admitted", i)
	addr := f.routeTo(i, wire.HostAPIPort)
	h := &node.HostAPI{
		Node: s.nodes[i].Name, Index: i, Addr: addr,
		Provisioner: f.c.Root.Person.At(addr, f.c.Root.HostCA, id),
		Reader:      f.c.API.Reader.At(addr, f.c.Root.HostCA, id),
		Foreign:     f.c.API.Foreign.At(addr, f.c.Root.HostCA, id),
	}
	s.apis[i] = h
	return h
}

// hostAs are naructl's flags that reach the API of host Node i as p.
func (f *fleet) hostAs(i int, p person) []string {
	h := f.hostOfNode(i)
	who := h.Provisioner
	who.File = p.file
	return who.Args()
}

// saysAdmitted reports whether host Node i said it was admitted: in the boot its admission came in, which
// for a joined host is the one before its join's reboot.
func (f *fleet) saysAdmitted(i int) bool {
	if f.seed != nil {
		if console, ok := f.seed.firstBoot[i]; ok {
			return strings.Contains(console, `"msg":"admitted"`)
		}
	}
	return f.node(i).WaitFor(f.t.Context(), bootTimeout, "admitted") == nil
}
