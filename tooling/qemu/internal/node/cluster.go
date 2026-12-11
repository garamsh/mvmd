package node

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/garamsh/mvmd/lib/wire"
	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
	"github.com/garamsh/mvmd/tooling/qemu/internal/mvmctl"
	"github.com/garamsh/mvmd/tooling/qemu/internal/testca"
)

// ClusterSpec says what N Nodes on one network boot.
type ClusterSpec struct {
	// N is the number of Nodes; their names are node-1 to node-N.
	N int
	// Disk is the image's naru.img, which the Nodes boot under OVMF.
	Disk string
	// Dir receives one directory per Node.
	Dir string
	// Inputs is the staged tree every Node's data disk carries.
	Inputs fixture.Inputs
	// ProbeOn is the number of the Node that runs the probe, or 0 for none.
	ProbeOn int
	// GenNode gives the Nodes the user-data and the certificates Mvmctl writes (naru ADR 0015) in place
	// of the stand-ins' (Config.NaruYAML): mvmd and the registry on each, and what the fields below
	// add.
	GenNode bool
	// Mvmctl is the mvmctl binary, which GenNode requires.
	Mvmctl mvmctl.Tool
	// NodeAPI, with GenNode, has node-1 run the signer from the naru-orch extension, bootstrapped from
	// a root request and a recovery key the cluster makes (signer.go): the signer issues its own Node
	// the certificate node-1's Node API serves (naru ADR 0125), and node-1's API is reachable from the host
	// through a forward. Cluster.Bootstrap reads root from the signer's console and makes the people
	// the test host reaches the APIs as.
	NodeAPI bool
	// SignerExtension is the gen node --extension value node-1's signer runs from: the Inputs' naru-orch
	// image by its SHA-256 when empty.
	SignerExtension string
	// Host, with NodeAPI, has node-1's user-data carry spec.host (region HostRegion, labels HostLabels)
	// and run mvm-hostd, which serves the certificate node-1's signer issued, and node-1's host API
	// reachable from the host through a forward. node-1 also runs naru-mvmdlist, which prints the
	// Machines its mvmd holds (naru ADR 0028).
	Host bool
	// Hosts, with Host, are the numbers of the Nodes that run mvm-hostd, each with a host API of its
	// own, a route and a second NIC with forwards. Empty is Node 1 alone. A host other than node-1 runs
	// no signer, and its pair is from the cluster's TEST-ONLY host authority (testca.Authority).
	Hosts []int
	// Forward, with GenNode, is guest ports of the second NIC that every Node has forwarded from a
	// loopback port of the test host (Cluster.Forwards): orchd's 7500, a socket proxy, the metrics.
	Forward []string
	// Capture records the shared network at every Node (Spec.Capture, Node.CapturePath).
	Capture bool
	// TimeServers, with GenNode, is node-1's spec.time.servers. The servers are on the test host, which
	// node-1 reaches at 10.0.2.2 over its second NIC, left unrestricted for it (Config.HostReach).
	TimeServers []string
	// SerialSocket gives every Node's serial port a socket nothing reads (Spec.SerialSocket).
	SerialSocket bool
	// ExtraServices, with GenNode, are services appended to every Node's user-data, after mvmctl's.
	ExtraServices []ExtraService
	// MemoryMiB, when not 0, is every Node's memory in place of the default (Config.MemoryMiB): a host
	// that runs a Node as a microVM needs the microVM's memory and its own.
	MemoryMiB int
	// HostMemoryMiB, when not 0, is the memory of the Nodes that run mvm-hostd in place of MemoryMiB:
	// a fleet's control Nodes keep the default while a host adds its microVMs' memory to it.
	HostMemoryMiB int
	// HostCPUs, when not 0, is the virtual CPUs of the Nodes that run mvm-hostd in place of the
	// default (Config.CPUs): hostd offers its CPUs less those of the microVMs it runs to orch's
	// placement, so a host that runs several microVMs needs their CPUs added to its own.
	HostCPUs int
	// RTCBase, when not empty, is every Node's -rtc base, so that the Nodes boot with a wrong clock.
	RTCBase string
	// ExtraDiskFirst attaches every Node's extra disk before its data disk.
	ExtraDiskFirst bool
	// WritableDisk boots every Node from its own copy of Disk, in the Node's directory, which it may
	// write: the ESP an upgrade stages the trial slot on. Without it the Nodes share Disk read-only.
	WritableDisk bool
	// Registries are the gen node --registry values of every Node of a GenNode cluster. When nil, each
	// Node trusts the registry service's authority for RegistryAddr through its configuration.
	Registries []string
	// AWSRegion, AWSTrustAnchor, AWSProfile and AWSRole, with Host, are every host's gen node --aws-*
	// flags, all or none: the ARNs of a Roles Anywhere profile (fake ones, in a test).
	AWSRegion, AWSTrustAnchor, AWSProfile, AWSRole string
	// EditUserData, when set, changes the user-data mvmctl wrote for a GenNode Node before the Node
	// starts: the test adds files, such as a credential helper, or a service's arguments.
	EditUserData func(c Config, file string) error
	// GenFlags, when set, gives gen node further flags for the Node c names: the sections of spec that
	// mvmctl has a flag for (--signer, --metrics-listen, --host-management-prefix).
	GenFlags func(c Config) []string
	// Configure, when set, changes each Node's Config before it starts, such as to give it routes.
	// It does not apply to a GenNode cluster, whose user-data is mvmctl's.
	Configure func(*Config)
}

// Cluster is the Nodes of one network.
type Cluster struct {
	Nodes []*Node
	// API is set when the cluster has NodeAPI; its people once Bootstrap has returned.
	API *NodeAPI
	// Root is root of node-1's signer, set by Bootstrap.
	Root   *Root
	signer *signerFiles
	// Host is set when the cluster has Host: node-1's, or nil when node-1 is no host.
	Host *HostAPI
	// Hosts is the host API of each Node that runs mvm-hostd, in the order of ClusterSpec.Hosts.
	Hosts []*HostAPI
	// HostCA is the certificate file of the cluster's test-only host authority, which the API
	// certificates of the hosts other than node-1 chain to and which orch trusts for them
	// (spec.orch.hostCA). It is set when the cluster has such hosts.
	HostCA string
	// Mcast is the multicast group, "230.78.0.1:port", the Nodes' NICs are on: what a Node or a server
	// started beside the cluster joins to be on its network.
	Mcast string
	// Forwards is, by Node name and guest port, the "127.0.0.1:port" of each ClusterSpec.Forward.
	Forwards map[string]map[string]string
}

// HostRegion and HostLabels are what a cluster with Host configures node-1's spec.host with.
const HostRegion = "eu-1"

// HostLabels are the labels of node-1's spec.host before a test changes them.
var HostLabels = []string{"disk=ssd"}

// HostAPI is how the test host reaches a host's API: the address of the forward and the people it
// is reached as (naru ADR 0028), set by Bootstrap.
type HostAPI struct {
	// Node is the name of the Node that runs it, and Index its number.
	Node  string
	Index int
	// Addr is "127.0.0.1:port", the host side of the forward to node-1's host API.
	Addr string
	// Provisioner is root and Reader a reader, both issued by node-1's signer. Foreign is a person of
	// an authority of its own: the server's certificate is still trusted, and the client's is not.
	Provisioner, Reader, Foreign Person
	// Route is "127.0.0.1:port", the host side of the forward to node-1's naru-mvmroute: the route
	// to the addresses of the microVMs on node-1's Machine prefix (see Cluster.RouteTo).
	Route string
}

// NodeAPI is how the test host reaches node-1's Node API: the address of the forward and the people
// it is reached as (naru ADR 0017, 0125), set by Bootstrap.
type NodeAPI struct {
	// Addr is "127.0.0.1:port", the host side of the forward to node-1's Node API.
	Addr string
	// Admin is root and Reader a reader, both issued by node-1's signer. Foreign is a person of an
	// authority of its own: the server's certificate is still trusted, and the client's is not.
	Admin, Reader, Foreign Person
}

// StartCluster boots N Nodes that share a network and returns them as soon as
// QEMU has started each. The caller must Stop it.
func StartCluster(spec ClusterSpec) (*Cluster, error) {
	if spec.N < 1 {
		return nil, errors.New("a cluster needs at least one Node")
	}
	if spec.Host && !spec.NodeAPI {
		return nil, errors.New("Host needs NodeAPI: the hosts are reached as people node-1's signer issues")
	}
	if spec.NodeAPI && !spec.GenNode {
		return nil, errors.New("NodeAPI needs GenNode: the user-data with spec.signer is mvmctl's")
	}
	// The Nodes of one cluster meet on a multicast group and port of their own, so that
	// clusters running side by side on one host do not share a network.
	mcast := fmt.Sprintf("230.78.0.1:%d", 20000+rand.IntN(40000))
	c := &Cluster{Mcast: mcast}
	var gen *genFiles
	if spec.GenNode {
		var err error
		if gen, err = newGenFiles(spec); err != nil {
			return nil, err
		}
		c.API, c.Hosts, c.Forwards, c.signer, c.HostCA = gen.api, gen.hostList, gen.forwarded, gen.signer, gen.hostCA
		if h := gen.hosts[1]; h != nil {
			c.Host = h.api
		}
	}
	for i := 1; i <= spec.N; i++ {
		if err := c.startNode(spec, gen, i); err != nil {
			c.Stop()
			return nil, err
		}
	}
	return c, nil
}

// startNode writes the user-data of Node i, when mvmctl writes it, and starts it.
func (c *Cluster) startNode(spec ClusterSpec, gen *genFiles, i int) error {
	name := fmt.Sprintf("node-%d", i)
	cfg := Config{
		Name: name, Index: i, Total: spec.N, Probe: i == spec.ProbeOn, Inputs: spec.Inputs, MemoryMiB: spec.MemoryMiB,
	}
	if spec.HostMemoryMiB > 0 && spec.isHost(i) {
		cfg.MemoryMiB = spec.HostMemoryMiB
	}
	if spec.HostCPUs > 0 && spec.isHost(i) {
		cfg.CPUs = spec.HostCPUs
	}
	if !spec.GenNode {
		ca, err := os.ReadFile(filepath.Join(spec.Inputs.Dir, "registry", "ca.pem"))
		if err != nil {
			return fmt.Errorf("read the registry's authority: %w", err)
		}
		cfg.RegistryCA = string(ca)
	}
	if spec.Configure != nil {
		spec.Configure(&cfg)
	}
	start := Spec{Config: cfg, Disk: spec.Disk, Dir: filepath.Join(spec.Dir, name), Mcast: c.Mcast, RTCBase: spec.RTCBase, SerialSocket: spec.SerialSocket, Capture: spec.Capture, ExtraDiskFirst: spec.ExtraDiskFirst}
	if spec.WritableDisk {
		own := filepath.Join(start.Dir, "naru.img")
		if err := copyDisk(spec.Disk, own); err != nil {
			return fmt.Errorf("copy the boot disk of %s: %w", name, err)
		}
		start.Disk, start.WritableDisk = own, true
	}
	if gen != nil {
		if spec.secondNIC(i) {
			start.Config.HostNIC = true
			start.Config.ExtraForwards = gen.extraForwards[i]
			if h := gen.hosts[i]; h != nil {
				start.Config.HostAPIHostPort = h.port
				start.Config.RouteHostPort = h.routePort
			}
			if i == 1 {
				start.Config.APIHostPort = gen.apiPort
				start.Config.HostReach = len(spec.TimeServers) > 0
			}
		}
		var err error
		if start.NaruYAML, start.NetworkConfig, err = gen.node(start.Config, spec); err != nil {
			return fmt.Errorf("write the user-data of %s: %w", name, err)
		}
	}
	n, err := Start(start)
	if err != nil {
		return fmt.Errorf("start %s: %w", name, err)
	}
	c.Nodes = append(c.Nodes, n)
	return nil
}

// ExtraService is a test's own service: a name and the guest path of a program the Inputs tree carries.
type ExtraService struct {
	Name, Binary string
	Args         []string
	Env          map[string]string
}

// hostNodes is the numbers of the Nodes that run mvm-hostd.
func (spec ClusterSpec) hostNodes() []int {
	switch {
	case !spec.Host:
		return nil
	case len(spec.Hosts) == 0:
		return []int{1}
	}
	return spec.Hosts
}

// isHost reports whether Node i runs mvm-hostd.
func (spec ClusterSpec) isHost(i int) bool { return slices.Contains(spec.hostNodes(), i) }

// secondNIC reports whether Node i has the second NIC: node-1, whose Node API and time servers the
// test host reaches, a host, and every Node when the cluster has forwards of its own.
func (spec ClusterSpec) secondNIC(i int) bool {
	return i == 1 || spec.isHost(i) || len(spec.Forward) > 0
}

// Stop ends every Node.
func (c *Cluster) Stop() {
	for _, n := range c.Nodes {
		n.Stop()
	}
}

// belowEphemeral is the first port of Linux's default ephemeral range (net.ipv4.ip_local_port_range,
// 32768 to 60999), which the kernel hands out for a bind to port 0 and for an outgoing connection.
const belowEphemeral = 32768

// picked holds the ports freePort has returned, which QEMU binds only once the cluster starts.
var picked = struct {
	sync.Mutex
	ports map[int]bool
}{ports: map[int]bool{}}

// freePort returns a TCP port on the loopback that nothing listens on now and that it has not
// returned before. A port is free only until QEMU binds it, so it is drawn from below the ephemeral
// range, where the kernel gives no port to another bind or connection in the meantime: a port of
// that range, closed again, went to another of a cluster's forwards (#466).
func freePort() (int, error) {
	picked.Lock()
	defer picked.Unlock()
	for range 1000 {
		port := 1024 + rand.IntN(belowEphemeral-1024)
		if picked.ports[port] {
			continue
		}
		l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			continue
		}
		_ = l.Close()
		picked.ports[port] = true
		return port, nil
	}
	return 0, errors.New("no free TCP port below the ephemeral range on the loopback")
}

// genFiles are what a GenNode cluster's user-data is written with: what node-1's signer is
// bootstrapped from, the TEST-ONLY host authority of the other hosts, and the forwards.
type genFiles struct {
	// api and apiPort are set when the cluster has a Node API, and signer is what node-1's signer is
	// bootstrapped from.
	api     *NodeAPI
	apiPort int
	signer  *signerFiles
	// hostAuthority signs the host API pair of each host other than node-1, and hostCA is the file of
	// its certificate; both are set when the cluster has such hosts.
	hostAuthority *testca.Authority
	hostCA        string
	// hosts is the host API of each host Node by number, and hostList the same in order.
	hosts    map[int]*hostFiles
	hostList []*HostAPI
	// extraForwards is the ClusterSpec.Forward of each Node by number, and forwarded the same by name.
	extraForwards map[int][]Forward
	forwarded     map[string]map[string]string
}

// hostFiles is a host's API and the host ports forwarded to its host API and to its naru-mvmroute.
type hostFiles struct {
	api             *HostAPI
	port, routePort int
}

func newGenFiles(spec ClusterSpec) (*genFiles, error) {
	g := &genFiles{
		hosts: map[int]*hostFiles{}, extraForwards: map[int][]Forward{}, forwarded: map[string]map[string]string{}}
	for i := 1; i <= spec.N; i++ {
		if !spec.secondNIC(i) {
			continue
		}
		name := fmt.Sprintf("node-%d", i)
		g.forwarded[name] = map[string]string{}
		for _, guest := range spec.Forward {
			fp, err := freePort()
			if err != nil {
				return nil, fmt.Errorf("pick a host port for the forward to %s: %w", guest, err)
			}
			g.extraForwards[i] = append(g.extraForwards[i], Forward{HostPort: fp, GuestPort: guest})
			g.forwarded[name][guest] = "127.0.0.1:" + strconv.Itoa(fp)
		}
	}
	if spec.NodeAPI {
		if err := g.nodeAPIFiles(spec); err != nil {
			return nil, err
		}
	}
	if spec.Host {
		if err := g.hostAPIFiles(spec); err != nil {
			return nil, err
		}
	}
	return g, nil
}

// node has mvmctl write the user-data and network-config of the Node c names, on the shared
// network. The serving certificate names the Nodes' address and the host forward's.
func (g *genFiles) node(c Config, spec ClusterSpec) (userData, networkConfig []byte, err error) {
	n := c.net()
	ones, _ := net.IPMask(net.ParseIP(n.Netmask).To4()).Size()
	dir := filepath.Join(spec.Dir, c.Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	a := mvmctl.Node{
		Name:    c.Name,
		Address: n.IP + "/" + strconv.Itoa(ones), MAC: n.MAC, Gateway: n.Gateway, Nameservers: n.Nameservers, Search: n.Search,
		MachinePrefix: n.MachinePrefix.String(), Firecracker: spec.Inputs.FirecrackerSHA256,
		Out: filepath.Join(dir, "naru.yaml"), NetworkConfig: filepath.Join(dir, "network-config"),
	}
	if c.HostNIC {
		a.TimeServers = spec.TimeServers
		a.ExtraNIC = c.HostMAC() + "=" + HostNICPrefix
	}
	testHost := spec.isHost(c.Index) && c.Index != 1
	if spec.isHost(c.Index) {
		a.HostRegion, a.HostLabels = HostRegion, HostLabels
		a.AWSRegion, a.AWSTrustAnchor, a.AWSProfile, a.AWSRole = spec.AWSRegion, spec.AWSTrustAnchor, spec.AWSProfile, spec.AWSRole
	}
	if testHost {
		a.Extra = append(a.Extra, testHostFlags(c, spec.Inputs.Extension)...)
	}
	a.Registries = spec.Registries
	if a.Registries == nil {
		a.Registries = []string{"host=" + fixture.RegistryAddr + ",ca=" + filepath.Join(spec.Inputs.Dir, "registry", "ca.pem")}
	}
	if c.Index == 1 && g.signer != nil {
		ext := g.signer.flags(c, spec.Inputs.Extension)
		if spec.SignerExtension != "" {
			ext[1] = spec.SignerExtension
		}
		a.Extra = append(a.Extra, ext...)
	}
	for i, s := range c.Storage {
		// mvmctl mounts the first disk where mvmd keeps its disks and the others under its own directory.
		if i == 0 && s.MountPoint != "" && s.MountPoint != wire.MvmdStorageMount {
			return nil, nil, fmt.Errorf("storage %q is mounted at %s; a Node mvmctl writes mounts its first disk at %s", s.Name, s.MountPoint, wire.MvmdStorageMount)
		}
		value := s.Device
		if s.Serial != "" {
			value = "serial:" + s.Serial
		}
		a.Storage = append(a.Storage, s.Name+"="+value)
	}
	if spec.GenFlags != nil {
		a.Extra = append(a.Extra, spec.GenFlags(c)...)
	}
	if err := spec.Mvmctl.GenNode(a); err != nil {
		return nil, nil, err
	}
	if testHost {
		if err := placeTestHostPair(a.Out, g.hostAuthority, c.Name, []net.IP{net.ParseIP(n.IP), net.IPv4(127, 0, 0, 1)}); err != nil {
			return nil, nil, err
		}
	}
	if spec.EditUserData != nil {
		if err := spec.EditUserData(c, a.Out); err != nil {
			return nil, nil, err
		}
	}
	for _, e := range spec.ExtraServices {
		svc := map[string]any{"name": e.Name, "binary": e.Binary}
		if len(e.Args) > 0 {
			svc["args"] = e.Args
		}
		if len(e.Env) > 0 {
			svc["env"] = e.Env
		}
		if err := appendService(a.Out, svc); err != nil {
			return nil, nil, err
		}
	}
	if c.StorageProbe != "" {
		if err := appendService(a.Out, storageProbeService(c.StorageProbe)); err != nil {
			return nil, nil, err
		}
	}
	if spec.isHost(c.Index) {
		if err := appendService(a.Out, map[string]any{
			"name": "naru88-mvmdlist", "binary": path.Join(fixture.GuestRoot, "bin/naru-mvmdlist"),
		}); err != nil {
			return nil, nil, err
		}
		if err := appendService(a.Out, map[string]any{
			"name": "naru88-mvmroute", "binary": path.Join(fixture.GuestRoot, "bin/naru-mvmroute"),
			"args": []string{"--listen", HostNICAddress + ":" + RoutePort, "--prefix", fmt.Sprintf("10.77.%d.0/24", c.Index)},
		}); err != nil {
			return nil, nil, err
		}
	}
	if userData, err = os.ReadFile(a.Out); err != nil {
		return nil, nil, err
	}
	networkConfig, err = os.ReadFile(a.NetworkConfig)
	return userData, networkConfig, err
}

// nodeAPIFiles makes what node-1's signer is bootstrapped from and picks the host port of the
// forward to node-1's Node API.
func (g *genFiles) nodeAPIFiles(spec ClusterSpec) error {
	port, err := freePort()
	if err != nil {
		return fmt.Errorf("pick a host port for the Node API: %w", err)
	}
	g.apiPort = port
	g.api = &NodeAPI{Addr: "127.0.0.1:" + strconv.Itoa(port)}
	g.signer, err = newSignerFiles(spec)
	return err
}

func yamlField(m *yaml.Node, key string) *yaml.Node {
	if m == nil {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// hostAPIFiles picks the host ports of each host Node's forwards and, when a host other than node-1
// runs mvm-hostd, makes the cluster's TEST-ONLY host authority, which signs those hosts' pairs, and
// writes its certificate to <dir>/host-ca.pem.
func (g *genFiles) hostAPIFiles(spec ClusterSpec) error {
	for _, i := range spec.hostNodes() {
		if i != 1 && g.hostAuthority == nil {
			var err error
			if g.hostAuthority, err = testca.New("host authority"); err != nil {
				return err
			}
			g.hostCA = filepath.Join(spec.Dir, "host-ca.pem")
			if err := os.WriteFile(g.hostCA, g.hostAuthority.CertPEM, 0o644); err != nil {
				return err
			}
		}
		if err := g.hostAPIFilesOf(i); err != nil {
			return err
		}
	}
	return nil
}

// hostAPIFilesOf picks the host ports of host Node i's forwards; Bootstrap names its people.
func (g *genFiles) hostAPIFilesOf(i int) error {
	f := &hostFiles{}
	var err error
	if f.port, err = freePort(); err != nil {
		return fmt.Errorf("pick a host port for the host API: %w", err)
	}
	if f.routePort, err = freePort(); err != nil {
		return fmt.Errorf("pick a host port for the route: %w", err)
	}
	f.api = &HostAPI{
		Node: fmt.Sprintf("node-%d", i), Index: i, Addr: "127.0.0.1:" + strconv.Itoa(f.port),
		Route: "127.0.0.1:" + strconv.Itoa(f.routePort),
	}
	g.hosts[i] = f
	g.hostList = append(g.hostList, f.api)
	return nil
}

// appendService appends svc to the services of the user-data in file, the last to start.
func appendService(file string, svc any) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	var extra yaml.Node
	enc, err := yaml.Marshal(svc)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(enc, &extra); err != nil {
		return err
	}
	services := yamlField(yamlField(doc.Content[0], "spec"), "services")
	if services == nil {
		return errors.New("the user-data has no spec.services")
	}
	services.Content = append(services.Content, extra.Content[0])
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	return os.WriteFile(file, out, 0o600)
}

// copyDisk writes the boot disk from to the file to, making its directory.
func copyDisk(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
