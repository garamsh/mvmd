//go:build qemu_real

package fleet_test

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/hostapi"
	"github.com/garamsh/mvmd/lib/orchapi"
	"github.com/garamsh/mvmd/lib/wire"
	"github.com/garamsh/mvmd/tooling/qemu/internal/distro"
)

// The exposure scenario (#275): a client on the LAN reaches a microVM of a network through a leased
// address, forwarded and through the PROXY protocol v2 listener of the host, and cannot once the lease
// is deleted, moved to the other host or not renewed. The client is naru-lanclient on a host outside
// the network, the backend is naru-entry probe in the microVM, and the host is read back through
// naru-nftprobe: the addresses on its interfaces and its DNAT rules. The operator's exposures below drive the same path
// through orch.
const (
	// The addresses are in the management prefix 10.78.0.0/24, so the client resolves them with ARP and
	// reaches the host that announced them.
	forwardAddr  = "10.78.0.80"
	proxyAddr    = "10.78.0.81"
	lanClient    = 1
	plainBackend = 30080
	proxyBackend = 30443
)

// lanClientProbe is the test program that dials each target it is given every few seconds and prints
// what answered.
const lanClientProbe = "naru-lanclient"

// lanLine is the latest line host i's probes printed under key, without the key: naru-nftprobe's
// lan-addr and nft-dnat.
func (f *fleet) lanLine(i int, key string) string { return f.probeLine(i, nftProbe, key) }

// answerOf is what the client on host i printed for target, or "" before it printed any.
func (f *fleet) answerOf(i int, target string) string {
	m := regexp.MustCompile(`(?:^|\s)` + regexp.QuoteMeta(target) + `=(\S+)`).FindStringSubmatch(f.probeLine(i, lanClientProbe, "lan"))
	if m == nil {
		return ""
	}
	return m[1]
}

// lanProbes starts naru-nftprobe on every host and the LAN client on host client, with the targets.
func (f *fleet) lanProbes(client int, targets ...string) {
	for _, h := range f.hosts() {
		f.runProbe(h, nftProbe)
	}
	f.runProbe(client, lanClientProbe, targets...)
}

func TestFleet_AClientOnTheLANReachesAMicroVMThroughALeasedAddressAndNotOnceTheLeaseEnds(t *testing.T) {
	targets := []string{forwardAddr + ":80", proxyAddr + ":443", forwardAddr + ":81"}
	f := newFleet(t, fleetOpts{controls: 1, hosts: 3, vmMiB: 1024, capture: true, lan: true})
	f.startOrch()
	f.enrollAndAdmit("eu-1", "disk=ssd")
	// Host 1 is the control host, 2 and 3 are the hosts that run the microVMs, and 4 is the client
	// outside the network: a third host that runs no microVM and holds no lease. The control host is
	// stopped below, so the client is a host that stays up.
	h1, h2, outside := 2, 3, 4
	f.lanProbes(outside, targets...)
	f.must(f.orch("network", "apply", "-f", f.networkFile(netA, prefixA)), "network apply "+netA)
	vm1, vm2 := f.netVMOn(h1, "a1", netA), f.netVMOn(h2, "a2", netA)
	// The leases below are the test's own, which no exposure of orch's holds, so orch's reconciler
	// would delete them; host 1, the only host that runs it, is stopped, and the hosts keep their
	// network without it.
	f.node(1).Stop()

	ctx := context.Background()
	first, second := f.hostClient(h1, f.root), f.hostClient(h2, f.root)
	forward := func(vm netVM) hostapi.ExposureRequest {
		return hostapi.ExposureRequest{Network: netA, Backends: []string{vm.ip}, LeaseSeconds: 15,
			Ports: []hostapi.ExposurePort{{Port: 80, Protocol: wire.ProtocolTCP, BackendPort: plainBackend}}}
	}
	proxied := func(vm netVM) hostapi.ExposureRequest {
		return hostapi.ExposureRequest{Network: netA, Backends: []string{vm.ip}, LeaseSeconds: 15, ProxyProtocol: "v2",
			Ports: []hostapi.ExposurePort{{Port: 443, Protocol: wire.ProtocolTCP, BackendPort: proxyBackend}}}
	}
	client := outside
	answer := func(target string) func() string { return func() string { return f.answerOf(client, target) } }
	reaches := func(target, prefix string) bool { return strings.HasPrefix(f.answerOf(client, target), prefix) }

	// Both leases are taken on the first host.
	_, err := first.PutExposure(ctx, forwardAddr, forward(vm1))
	require.NoError(t, err)
	_, err = first.PutExposure(ctx, proxyAddr, proxied(vm1))
	require.NoError(t, err)

	// The client reaches the microVM through each, and the microVM reports the address it saw: for the
	// forwarded flow the source of the packet, for the proxied one the client's own address, which only
	// the PROXY header carries.
	eventually(t, "the client reaches the forwarded port", func() bool { return reaches(forwardAddr+":80", "src=10.") })
	eventually(t, "the client reaches the proxied port and the microVM names the client", func() bool {
		return reaches(proxyAddr+":443", "proxy-src="+nodeIP(outside)+":")
	})
	assert.Equal(t, "fail", f.answerOf(client, forwardAddr+":81"), "the control: a port the lease does not name is not forwarded")

	// The host holds what the lease says: the addresses on its interface and the DNAT of the forwarded
	// port to the microVM's BackendPort, and none for the proxied one, which its own listener serves.
	eventually(t, "the host reports the addresses and the DNAT", func() bool {
		return strings.Contains(f.lanLine(h1, "lan-addr"), distro.FleetNIC+"=") &&
			strings.Contains(f.lanLine(h1, "lan-addr"), forwardAddr+"/32") && strings.Contains(f.lanLine(h1, "lan-addr"), proxyAddr+"/32") &&
			strings.Contains(f.lanLine(h1, "nft-dnat"), forwardAddr+":80/tcp=") &&
			strings.Contains(f.lanLine(h1, "nft-dnat"), vm1.ip+fmt.Sprintf(".%d", plainBackend))
	})
	assert.NotContains(t, f.lanLine(h1, "nft-dnat"), proxyAddr, "the proxied exposure is not forwarded by the table")
	assert.NotContains(t, f.lanLine(h2, "lan-addr"), forwardAddr, "the second host does not hold it")

	// Renewed every 5 s, the leases outlive their 15 s.
	for range 4 {
		time.Sleep(5 * time.Second)
		_, err := first.PutExposure(ctx, forwardAddr, forward(vm1))
		require.NoError(t, err)
		_, err = first.PutExposure(ctx, proxyAddr, proxied(vm1))
		require.NoError(t, err)
	}
	assert.True(t, reaches(forwardAddr+":80", "src="), "the control: a renewed lease still answers after 20 s")

	// Deleted, the forwarded address leaves the interface and the table and the client no longer reaches
	// it, and the other lease is untouched.
	require.NoError(t, first.DeleteExposure(ctx, forwardAddr))
	eventually(t, "the address and its DNAT are gone from the first host", func() bool {
		return !strings.Contains(f.lanLine(h1, "lan-addr"), forwardAddr) && !strings.Contains(f.lanLine(h1, "nft-dnat"), forwardAddr)
	})
	eventually(t, "the client no longer reaches the forwarded port", func() bool { return f.answerOf(client, forwardAddr+":80") == "fail" })
	assert.True(t, reaches(proxyAddr+":443", "proxy-src="), "the control: the other lease still answers")

	// The address moves: the second host takes it, announces it, and the client reaches the microVM there.
	_, err = second.PutExposure(ctx, forwardAddr, forward(vm2))
	require.NoError(t, err)
	eventually(t, "the client reaches the forwarded port on the second host", func() bool {
		return reaches(forwardAddr+":80", "src=10.") && strings.Contains(f.lanLine(h2, "lan-addr"), forwardAddr+"/32")
	})
	assert.Contains(t, f.lanLine(h2, "nft-dnat"), vm2.ip+fmt.Sprintf(".%d", plainBackend))

	// Not renewed, the leases end on both hosts, the addresses and the table with them.
	eventually(t, "the leases end and the client reaches nothing", func() bool {
		return answer(forwardAddr+":80")() == "fail" && answer(proxyAddr+":443")() == "fail"
	})
	for _, h := range []int{h1, h2} {
		eventually(t, hostName(h)+" holds neither address nor rule", func() bool {
			return !strings.Contains(f.lanLine(h, "lan-addr"), "10.78.0.8") && !strings.Contains(f.lanLine(h, "nft-dnat"), "10.78.0.8")
		})
	}
	for _, c := range []*hostapi.Client{first, second} {
		got, err := c.Exposures(ctx)
		require.NoError(t, err)
		assert.Empty(t, got)
	}
}

// The operator's exposure (naru ADR 0102): orch assigns the address from the operator's pool, a host
// announces it on the LAN, and a client outside the network reaches a microVM through it. The host that
// announces is stopped and the address moves to the other; the exposure is deleted and the address is freed.
const (
	lbPool = "10.78.0.80/29"
	// lbAddress is the lowest address of lbPool, which orch assigns first.
	lbAddress = "10.78.0.80"
	lbService = "web"
)

// applyExposure declares the operator's exposure id with mvmctl.
func (f *fleet) applyExposure(id string, spec orchapi.ExposureSpec) result {
	f.t.Helper()
	b, err := json.Marshal(struct {
		ID string `json:"id"`
		orchapi.ExposureSpec
	}{id, spec})
	require.NoError(f.t, err)
	return f.orch("exposure", "apply", "-f", f.file("exposure-"+id+".json", string(b)))
}

// exposureOf reads one exposure of network with mvmctl; ok is false when orch does not show it.
func (f *fleet) exposureOf(network, id string) (e orchapi.Exposure, ok bool) {
	got := f.orch("exposure", "get", network, id)
	if got.Err != nil {
		return orchapi.Exposure{}, false
	}
	return e, json.Unmarshal([]byte(got.Stdout), &e) == nil
}

func TestFleet_TheOperatorsExposureGetsALANAddressThatMovesWithItsHostAndIsFreedOnDelete(t *testing.T) {
	target := lbAddress + ":80"
	f := newFleet(t, fleetOpts{controls: 1, hosts: 2, vmMiB: 1024, capture: true, lan: true})
	f.startOrch()
	hostIDs := f.enrollAndAdmit("eu-1", "disk=ssd")
	h1, h2 := 2, 3
	f.lanProbes(lanClient, target)
	f.must(f.orch("network", "apply", "-f", f.networkFile(netA, prefixA)), "network apply "+netA)
	vm1, vm2 := f.netVMOn(h1, "a1", netA), f.netVMOn(h2, "a2", netA)
	f.must(f.orch("address-pool", "apply", "-f", f.file("pool.yaml", "name: lan\ncidrs: ["+lbPool+"]\nnetworks: ["+netA+"]\n")), "address-pool apply")

	spec := orchapi.ExposureSpec{
		Network: netA, Pool: "lan", Backends: []string{vm1.ip, vm2.ip},
		Ports: []orchapi.ExposurePort{{Protocol: "TCP", Port: 80, BackendPort: plainBackend}},
	}
	client := lanClient
	reaches := func() bool { return strings.HasPrefix(f.answerOf(client, target), "src=10.") }
	holds := func(i int) bool { return strings.Contains(f.lanLine(i, "lan-addr"), lbAddress+"/32") }
	announced := func(wantHost string) func() bool {
		return func() bool {
			e, ok := f.exposureOf(netA, lbService)
			return ok && e.Phase == orchapi.ExposureAnnounced && (wantHost == "" || e.Host == wantHost)
		}
	}

	// The operator declares it; orch assigns the pool's lowest address and one host announces it.
	applied := f.must(f.applyExposure(lbService, spec), "exposure apply")
	require.Contains(t, applied, "address "+lbAddress, "the lowest free address of the pool")
	eventually(t, "a host announces the address", announced(""))
	holder := map[string]int{hostIDs[h1]: h1, hostIDs[h2]: h2}
	first, ok := f.exposureOf(netA, lbService)
	require.True(t, ok)
	holderNode := holder[first.Host]
	require.NotZero(t, holderNode, "the announcing host is one of the two")
	otherNode := h1 + h2 - holderNode
	eventually(t, "the client outside the network reaches a microVM through the address", reaches)
	// The probe prints the addresses every few seconds, so its line can lag the client's answer.
	eventually(t, "the announcing host holds the address on its LAN interface", func() bool { return holds(holderNode) })
	assert.False(t, holds(otherNode), "the other host does not: one host answers an address at a time")

	wild := spec
	wild.Backends = []string{"10.250.0.1"}
	assert.Error(t, f.applyExposure("wild", wild).Err, "a backend that is no member of the network is refused")

	// The announcing host is lost: the address moves to the other host after the lease and the skew, and the
	// client reaches the microVM that runs there.
	f.node(holderNode).Stop()
	eventually(t, "the address is announced by the other host", announced(hostIDs[otherNode]))
	eventually(t, "the other host holds it and the client reaches a microVM again", func() bool { return holds(otherNode) && reaches() })
	assert.Contains(t, f.lanLine(otherNode, "nft-dnat"), []string{vm1.ip, vm2.ip}[otherNode-h1],
		"it forwards to the microVM that runs on it")

	// Deleted, the address leaves the host and the client no longer reaches it, and orch frees it: another
	// exposure is given the same address.
	f.must(f.orch("exposure", "delete", netA, lbService), "exposure delete")
	eventually(t, "the host removed the address", func() bool { return !holds(otherNode) })
	eventually(t, "the client reaches nothing", func() bool { return f.answerOf(client, target) == "fail" })
	// A get no longer shows the record at once; the list shows it while it releases, so the wait is on that list.
	eventually(t, "orch freed the address: the list no longer holds the exposure", func() bool {
		list := f.orch("exposure", "list")
		return list.Err == nil && !strings.Contains(list.Stdout, lbService)
	})
	// The new exposure names only the microVM that still runs: the other's host was stopped above, and
	// orch refuses a backend that is no live member of the network.
	live := spec
	live.Backends = []string{[]string{vm1.ip, vm2.ip}[otherNode-h1]}
	again := f.must(f.applyExposure("again", live), "exposure apply again")
	assert.Contains(t, again, "address "+lbAddress, "the control: the freed address is the lowest free one again")
}

// An exposure is leased only to a host that runs one of its backends: a client outside the network
// reaches it, the host that runs no backend is not leased the address, and the address moves to the host
// the backend moved to when the operator names it.
func TestFleet_AnExposureIsLeasedOnlyToTheHostOfItsBackendAndMovesWithIt(t *testing.T) {
	target := lbAddress + ":80"
	f := newFleet(t, fleetOpts{controls: 1, hosts: 2, vmMiB: 1024, capture: true, lan: true})
	f.startOrch()
	hostIDs := f.enrollAndAdmit("eu-1", "disk=ssd")
	h1, h2 := 2, 3
	f.lanProbes(lanClient, target)
	f.must(f.orch("network", "apply", "-f", f.networkFile(netA, prefixA)), "network apply "+netA)
	vm1, vm2 := f.netVMOn(h1, "a1", netA), f.netVMOn(h2, "a2", netA)
	f.must(f.orch("address-pool", "apply", "-f", f.file("pool.yaml", "name: lan\ncidrs: ["+lbPool+"]\nnetworks: ["+netA+"]\n")), "address-pool apply")

	client := lanClient
	reaches := func() bool { return strings.HasPrefix(f.answerOf(client, target), "src=10.") }
	holds := func(i int) bool { return strings.Contains(f.lanLine(i, "lan-addr"), lbAddress+"/32") }
	announcedBy := func(host string) func() bool {
		return func() bool {
			e, ok := f.exposureOf(netA, lbService)
			return ok && e.Phase == orchapi.ExposureAnnounced && e.Host == host
		}
	}
	spec := func(backend string) orchapi.ExposureSpec {
		return orchapi.ExposureSpec{Network: netA, Pool: "lan", Backends: []string{backend},
			Ports: []orchapi.ExposurePort{{Protocol: "TCP", Port: 80, BackendPort: plainBackend}}}
	}

	// The backend runs on the first host: it answers, the other holds nothing and forwards nothing.
	f.must(f.applyExposure(lbService, spec(vm1.ip)), "exposure apply")
	eventually(t, "the host of the backend announces the address", announcedBy(hostIDs[h1]))
	eventually(t, "the client outside the network reaches the backend", func() bool { return holds(h1) && reaches() })
	assert.False(t, holds(h2), "the host with no backend is not leased the address")
	assert.Contains(t, f.lanLine(h1, "nft-dnat"), vm1.ip)
	assert.NotContains(t, f.lanLine(h1, "nft-dnat"), vm2.ip, "the microVM that is no backend is not forwarded to")
	assert.NotContains(t, f.lanLine(h2, "nft-dnat"), lbAddress, "nothing is forwarded from the other host")

	// The backend moves to the second host: the exposure is applied again with it, and the address moves.
	f.must(f.applyExposure(lbService, spec(vm2.ip)), "exposure apply again")
	eventually(t, "the address is announced by the host the backend moved to", announcedBy(hostIDs[h2]))
	eventually(t, "the client reaches the backend again through it", func() bool { return holds(h2) && !holds(h1) && reaches() })
}

// The operator's exposure of a member's port outside a Service's old range (naru ADR 0102), as of a member's
// API server on 6443, at the address the operator declared.
func TestFleet_TheOperatorDeclaresALANAddressForAMembersPortAndReleasesIt(t *testing.T) {
	target := lbAddress + ":6443"
	f := newFleet(t, fleetOpts{controls: 1, hosts: 2, vmMiB: 1024, capture: true, lan: true})
	f.startOrch()
	f.enrollAndAdmit("eu-1", "disk=ssd")
	h1 := 2
	f.lanProbes(lanClient, target)
	f.must(f.orch("network", "apply", "-f", f.networkFile(netA, prefixA)), "network apply "+netA)
	vm1 := f.netVMOn(h1, "a1", netA)
	f.must(f.orch("address-pool", "apply", "-f", f.file("pool.yaml", "name: lan\ncidrs: ["+lbPool+"]\nnetworks: ["+netA+"]\n")), "address-pool apply")

	file := f.file("api.yaml", "id: api\nnetwork: "+netA+"\npool: lan\nrequestedAddress: "+lbAddress+"\nports: [{protocol: TCP, port: 6443, backendPort: 6443}]\nbackends: ["+vm1.ip+"]\n")
	f.must(f.orch("exposure", "apply", "-f", file), "exposure apply")
	got := f.orch("exposure", "get", netA, "api")
	require.NoError(t, got.Err)
	assert.Contains(t, got.Stdout, lbAddress, "the address is the declared one")

	client := lanClient
	eventually(t, "the client outside the network reaches the microVM's port 6443 through the address", func() bool {
		return strings.HasPrefix(f.answerOf(client, target), "src=10.")
	})

	f.must(f.orch("exposure", "delete", netA, "api"), "exposure delete")
	eventually(t, "the client reaches nothing once the operator released it", func() bool { return f.answerOf(client, target) == "fail" })
}
