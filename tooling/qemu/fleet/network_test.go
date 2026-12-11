//go:build qemu_real

package fleet_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/hostapi"
	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/wire"
	"github.com/garamsh/mvmd/tooling/qemu/internal/distro"
	"github.com/garamsh/mvmd/tooling/qemu/internal/pcap"
)

// The network scenario (#100): one control host and two hosts, networks neta and netb declared on orch
// with mvmctl, and a microVM of each network on each host. The microVMs run naru-entry's probe, which the
// test host drives through a forward over the SSH of the host the microVM is on: a microVM dials a TCP
// address, sends a datagram, sends a datagram with a forged source, and lists the datagrams it received.
// naru-nftprobe prints the host's nftables counters on its journal, and the capture of the shared
// network shows what crosses between the hosts.

const (
	probePort  = "8080" // where naru-entry serves probe when a microVM runs it with no arguments
	prefixA    = "10.201.0.0/16"
	prefixB    = "10.202.0.0/16"
	netA, netB = "neta", "netb"
	nftProbe   = "naru-nftprobe"
)

// netVM is a microVM of the scenario, and the loopback address of the test host that reaches its probe.
type netVM struct {
	name, ip string
	host     int // the number of the host
	base     string
}

// probeBody is the request that creates a probing microVM on the network.
func probeBody(t *testing.T, name, network string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"name": name, "image": image.Repository + "@" + image.Digest,
		"cpu": 1, "memory": 256 << 20, "rootDiskBytes": 1 << 30, "network": network,
		// A microVM carries no network policy by default and mvmd drops its ingress: every source may reach it, and
		// the microVM may send anywhere, so that the drops the scenario counts are hostd's table's.
		"networkPolicy": map[string]any{
			"ingress": []map[string]any{{"prefix": "0.0.0.0/0", "protocol": "any"}},
			"egress":  []map[string]any{{"prefix": "0.0.0.0/0", "protocol": "any"}},
		},
	})
	require.NoError(t, err)
	p := filepath.Join(t.TempDir(), name+".json")
	require.NoError(t, os.WriteFile(p, body, 0o600))
	return p
}

// hostCtl runs mvmctl against the API of host i as root.
func (f *fleet) hostCtl(i int, args ...string) result {
	return nrun(append(append([]string{}, args...), f.hostAs(i, f.root)...)...)
}

// netVMOn creates the microVM on host i, which takes however long orch needs to declare the
// network on that host, and returns it with its address and the forward to its probe.
func (f *fleet) netVMOn(i int, name, network string) netVM {
	t := f.t
	file := probeBody(t, name, network)
	var last string
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("the last answer of microvm create: " + last)
		}
	})
	eventually(t, name+" is created once orch has declared "+network+" on "+hostName(i), func() bool {
		r := f.hostCtl(i, "microvm", "create", "-f", file)
		last = fmt.Sprintf("%v: %s %s", r.Err, r.Stdout, r.Stderr)
		return r.Err == nil
	})
	var ip string
	eventually(t, name+" runs and has an address", func() bool {
		r := f.hostCtl(i, "microvm", "get", name)
		var vm struct {
			State     string   `json:"state"`
			Network   string   `json:"network"`
			Addresses []string `json:"addresses"`
		}
		if r.Err != nil || json.Unmarshal([]byte(r.Stdout), &vm) != nil || vm.State != "running" || len(vm.Addresses) == 0 {
			return false
		}
		assert.Equal(t, network, vm.Network, "%s is a member of the network it was created on", name)
		ip = strings.SplitN(vm.Addresses[0], "/", 2)[0]
		return true
	})
	return netVM{name: name, ip: ip, host: i, base: "http://" + f.forwardTo(i, net.JoinHostPort(ip, probePort))}
}

// try is the probe's answer to a request of one line, or false when it did not answer.
func (v netVM) try(pathQuery string) (string, bool) {
	resp, err := http.Get(v.base + pathQuery)
	if err != nil {
		return "", false
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return strings.TrimSpace(string(b)), err == nil
}

// call is try, repeated until the probe answers.
func (v netVM) call(t *testing.T, pathQuery string) string {
	t.Helper()
	var body string
	eventually(t, v.name+" answers "+pathQuery, func() bool {
		var ok bool
		body, ok = v.try(pathQuery)
		return ok
	})
	return body
}

// dials is whether the microVM reaches the TCP address.
func (v netVM) dials(t *testing.T, target string) bool {
	t.Helper()
	return v.call(t, "/probe?target="+target) == "ok"
}

// parseReceived reads the probe's /received: "<address> <count>" per line.
func parseReceived(body string) map[string]int {
	got := map[string]int{}
	for line := range strings.SplitSeq(body, "\n") {
		var addr string
		var n int
		if _, err := fmt.Sscanf(line, "%s %d", &addr, &n); err == nil {
			got[addr] = n
		}
	}
	return got
}

// received is the datagrams the microVM got, by source address.
func (v netVM) received(t *testing.T) map[string]int {
	t.Helper()
	return parseReceived(v.call(t, "/received"))
}

// counter is the packets of the nft counter whose comment is key (spaces as underscores), from the
// last line naru-nftprobe printed on host i's journal, or -1 when it printed none.
func (f *fleet) counter(i int, key string) int {
	line := f.probeLine(i, nftProbe, "nft")
	if line == "" {
		return -1
	}
	m := regexp.MustCompile(`(?:^|\s)` + regexp.QuoteMeta(key) + `=(\d+)`).FindStringSubmatch(line)
	if m == nil {
		return 0
	}
	var n int
	_, _ = fmt.Sscan(m[1], &n)
	return n
}

// ingressDrops is whether host i's last report of mvmd's ingress chains has one whose policy is drop
// and whose only accepted source is addr: the chain of the tap of the microVM that holds addr.
func (f *fleet) ingressDrops(i int, addr string) bool {
	for c := range strings.FieldsSeq(f.probeLine(i, nftProbe, "nft-ingress")) {
		if strings.HasSuffix(c, "=drop:"+addr) {
			return true
		}
	}
	return false
}

func (f *fleet) networkFile(name, prefix string) string {
	return f.file(name+".yaml", fmt.Sprintf("name: %s\nprefix: %s\n", name, prefix))
}

// hostClient is lib/hostapi's client of host i's API as p, for the calls mvmctl has no command for,
// over mutual TLS with the person's certificate, trusting both authorities a host's pair may be of.
func (f *fleet) hostClient(i int, p person) *hostapi.Client {
	f.t.Helper()
	enc, err := os.ReadFile(p.file)
	require.NoError(f.t, err)
	pass, err := os.ReadFile(f.pass)
	require.NoError(f.t, err)
	who, err := identity.DecryptPerson(strings.TrimSpace(string(pass)), enc)
	require.NoError(f.t, err)
	roots := x509.NewCertPool()
	require.True(f.t, roots.AppendCertsFromPEM(append(append([]byte{}, f.hostCA.CertPEM...), f.hostAuthority...)))
	pair := tls.Certificate{Certificate: [][]byte{who.Cert.Raw}, PrivateKey: who.Key, Leaf: who.Cert}
	hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}, ServerName: hostName(i)},
		DisableKeepAlives: true,
	}}
	return hostapi.NewClient("https://"+f.hostAPI(i), hc)
}

func TestFleet_NetworksAreSeparateMembershipSetsAndOnlyWireGuardCrossesBetweenTheHosts(t *testing.T) {
	f := newFleet(t, fleetOpts{controls: 1, hosts: 2, vmMiB: 1024, capture: true})
	f.startOrch()
	f.enrollAndAdmit("eu-1", "disk=ssd")
	h1, h2 := 2, 3
	for _, h := range f.hosts() {
		f.runProbe(h, nftProbe)
	}

	// Orch declares the networks; the leader tells every admitted host within --network-interval.
	for name, prefix := range map[string]string{netA: prefixA, netB: prefixB} {
		f.must(f.orch("network", "apply", "-f", f.networkFile(name, prefix)), "network apply "+name)
	}
	listed := f.must(f.orch("network", "list"), "network list")
	assert.Contains(t, listed, netA)
	assert.Contains(t, listed, netB)

	a1, a2 := f.netVMOn(h1, "a1", netA), f.netVMOn(h2, "a2", netA)
	b1, b2 := f.netVMOn(h1, "b1", netB), f.netVMOn(h2, "b2", netB)
	a1b := f.netVMOn(h1, "a1b", netA)

	// A to A answers on the same host, and across the hosts once the leader has declared the members
	// remote: the TCP dial and a datagram.
	var dialed string
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("a1's last answer to the dial of a2: " + dialed)
		}
	})
	eventually(t, "a1 reaches a2 across the hosts", func() bool {
		body, ok := a1.try("/probe?target=" + a2.ip + ":" + probePort)
		dialed = fmt.Sprintf("%q, answered: %v", body, ok)
		return ok && body == "ok"
	})
	assert.True(t, a1.dials(t, a1b.ip+":"+probePort), "a1 reaches a1b on its own host")
	assert.Equal(t, "sent", a1.call(t, "/send?dst="+a2.ip))
	eventually(t, "a2 receives a1's datagram from a1's address", func() bool {
		body, _ := a2.try("/received")
		return parseReceived(body)[a1.ip] > 0
	})

	// These do not answer from A: B's microVMs on either host, the control host's orch, both hosts' host
	// API at the host's address, at the harness NIC's and at the gateway of the Machine prefix, and the
	// management prefix.
	denied := []string{b1.ip + ":" + probePort, b2.ip + ":" + probePort, net.JoinHostPort(nodeIP(1), orchPort)}
	for _, h := range []int{h1, h2} {
		denied = append(denied,
			net.JoinHostPort(nodeIP(h), wire.HostAPIPort), net.JoinHostPort(distro.HarnessAddress, wire.HostAPIPort),
			fmt.Sprintf("10.77.%d.1:%s", h, wire.HostAPIPort))
	}
	for _, target := range denied {
		assert.False(t, a1.dials(t, target), "a microVM of net A does not reach %s", target)
	}
	assert.False(t, a2.dials(t, b1.ip+":"+probePort), "nor a2 reaches b1")
	assert.True(t, b1.dials(t, b2.ip+":"+probePort), "the control: B reaches B across the hosts")
	// A connection from a tap to the host is counted by the tap's rule, which comes before the
	// network's; the network's counts a member that arrives by the tunnel.
	eventually(t, "the host counts the drops", func() bool {
		return f.counter(h1, netA+"_to_another_network") > 0 && f.counter(h1, "microVM_to_the_host") > 0 && f.counter(h1, netA+"_to_management") > 0
	})

	// A forged source is dropped: an address outside every network and the address of a member of the
	// network on another host, which no local member holds. The forged datagram never arrives. It is
	// mvmd that drops it: the ingress chain of the microVM's tap has the policy drop and accepts IPv4
	// from the microVM's own address only, which is before hostd's rule, so hostd counts none of it.
	assert.Equal(t, "sent", a1.call(t, "/spoof?src=192.0.2.7&dst="+a2.ip))
	assert.Equal(t, "sent", a1.call(t, "/spoof?src="+a2.ip+"&dst="+a1b.ip))
	eventually(t, "mvmd's ingress chain of a1's tap drops all but a1's address", func() bool { return f.ingressDrops(h1, a1.ip) })
	time.Sleep(3 * time.Second)
	assert.Zero(t, a2.received(t)["192.0.2.7"], "the outside source arrives nowhere")
	assert.Zero(t, a1b.received(t)[a2.ip], "the other member's address as a source arrives nowhere")
	assert.Greater(t, a2.received(t)[a1.ip], 0, "the control: a datagram from a1's own address arrives")

	// What crosses between the hosts is WireGuard: UDP to the tunnel port, and the payloads of the
	// datagrams and of the probe's answers are in none of the capture's frames.
	for range 5 {
		assert.Equal(t, "sent", a1.call(t, "/send?dst="+a2.ip))
		assert.True(t, a1.dials(t, a2.ip+":"+probePort))
	}
	time.Sleep(2 * time.Second)
	capture, err := pcap.Read(f.node(1).CapturePath())
	require.NoError(t, err)
	between := capture.Between([]netip.Addr{netip.MustParseAddr(nodeIP(h1)), netip.MustParseAddr(nodeIP(h2))})
	require.NotEmpty(t, between, "the capture shows the two hosts' traffic")
	for _, p := range between {
		assert.True(t, p.IsWireGuard(51820), "%v -> %v proto %d ports %d -> %d is not WireGuard", p.Src, p.Dst, p.Proto, p.SrcPort, p.DstPort)
	}
	for _, marker := range []string{"naru94-datagram", "naru94-forged", "naru91-entry-answer"} {
		assert.False(t, bytes.Contains(capture.Raw, []byte(marker)), "%q is in the capture, so it crossed in the clear", marker)
	}
}
