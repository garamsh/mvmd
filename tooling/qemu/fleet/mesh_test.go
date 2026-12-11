//go:build qemu_real

package fleet_test

import (
	"bytes"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/tooling/qemu/internal/distro"
	"github.com/garamsh/mvmd/tooling/qemu/internal/pcap"
)

// The mesh scenario (#385, naru ADR 0113): orch gives each admitted host an address of the profile's mesh
// pool, hostd puts it on the tunnel, and a TCP connection from one host's mesh address to the
// other's crosses the tunnel. naru-meshprobe on every host answers on its mesh address and connects
// to the others'; the interface's counters and the capture show the connection went through
// WireGuard.
const (
	meshPool      = "10.99.0.0/29"
	meshPort      = "7900"
	meshInterface = "wg-naru"
)

// meshCandidates is every address the pool gives a host: the first is skipped.
var meshCandidates = []string{"10.99.0.1", "10.99.0.2", "10.99.0.3"}

// meshProbe is the test program that answers on a host's mesh address and connects to the others'.
const meshProbe = "naru-meshprobe"

// meshReport is the latest line naru-meshprobe printed on a host.
type meshReport struct {
	self    string
	answers map[string]string
	rx, tx  uint64
}

func (f *fleet) meshOf(i int) (meshReport, bool) {
	line := f.probeLine(i, meshProbe, "mesh")
	if line == "" {
		return meshReport{}, false
	}
	r := meshReport{answers: map[string]string{}}
	for _, m := range regexp.MustCompile(`(\S+)=(\S+)`).FindAllStringSubmatch(line, -1) {
		switch m[1] {
		case "self":
			r.self = m[2]
		case "rx":
			r.rx, _ = strconv.ParseUint(m[2], 10, 64)
		case "tx":
			r.tx, _ = strconv.ParseUint(m[2], 10, 64)
		default:
			r.answers[m[1]] = m[2]
		}
	}
	return r, true
}

// meshProfile sets the host profile with the mesh pool before the hosts are admitted, so each takes its
// address of the pool at admission. Of the profile, only the mesh pool reaches a host the harness
// configured with flags: orch gives it the address with the peers.
func (f *fleet) meshProfile(pool string) {
	profile := filepath.Join(f.dir, "host-profile.yaml")
	f.must(nrun("gen", "host-profile", "--firecracker-sha256", firecrackerSHA256,
		"--machine-pool", "10.77.0.0/16", "--mesh-pool", pool,
		"--orch-url", "https://"+nodeIP(1)+":"+orchPort, "--orch-ca-sha256", f.caSHA,
		"--host-management-prefix", managementPrefix, "--host-egress-interface", distro.FleetNIC, "--host-tunnel-port", "51820",
		"--out", profile), "gen host-profile")
	f.must(f.orch("host", "profile", "set", "-f", profile), "host profile set")
}

func TestFleet_AConnectionFromOneHostsMeshAddressReachesTheOthersThroughTheTunnel(t *testing.T) {
	f := newFleet(t, fleetOpts{controls: 1, hosts: 2, capture: true})
	f.startOrch()
	f.meshProfile(meshPool)
	ids := f.enrollAndAdmit("eu-1")
	h1, h2 := 2, 3
	for _, h := range f.hosts() {
		f.runProbe(h, meshProbe, append([]string{meshInterface, meshPort}, meshCandidates...)...)
	}

	// Orch lists each host with its own address of the pool.
	pool := netip.MustParsePrefix(meshPool)
	given := map[string]string{}
	eventually(t, "orch lists both hosts with a mesh address", func() bool {
		for _, h := range f.hostList(1) {
			if h.MeshAddress != "" {
				given[h.ID] = h.MeshAddress
			}
		}
		return len(given) == 2
	})
	a, b := given[ids[h1]], given[ids[h2]]
	assert.NotEqual(t, a, b, "each host has its own")
	for _, addr := range []string{a, b} {
		assert.True(t, pool.Contains(netip.MustParseAddr(addr)), "%s is in the pool", addr)
	}

	// Each host's tunnel holds the address orch gave it, and a connection from it reaches the other's.
	var before map[int]meshReport
	eventually(t, "each host connects from its mesh address to the other's", func() bool {
		before = map[int]meshReport{}
		for i, pair := range map[int][2]string{h1: {a, b}, h2: {b, a}} {
			r, ok := f.meshOf(i)
			if !ok || r.self != pair[0] || r.answers[pair[1]] != pair[1] {
				return false
			}
			before[i] = r
		}
		return true
	})
	for _, i := range []int{h1, h2} {
		for _, addr := range meshCandidates {
			if addr != a && addr != b {
				assert.Equal(t, "fail", before[i].answers[addr], "the control: %s, which no host holds, answers %s nothing", addr, hostName(i))
			}
		}
	}

	// The connections went through the tunnel: its counters grow with them, and what crosses between
	// the hosts is WireGuard, with the answers in none of its frames.
	time.Sleep(6 * time.Second)
	for _, i := range []int{h1, h2} {
		after, ok := f.meshOf(i)
		require.True(t, ok)
		assert.Greater(t, after.rx, before[i].rx, "%s: the tunnel received", hostName(i))
		assert.Greater(t, after.tx, before[i].tx, "%s: the tunnel sent", hostName(i))
	}
	capture, err := pcap.Read(f.node(1).CapturePath())
	require.NoError(t, err)
	between := capture.Between([]netip.Addr{netip.MustParseAddr(nodeIP(h1)), netip.MustParseAddr(nodeIP(h2))})
	require.NotEmpty(t, between, "the capture shows the two hosts' traffic")
	for _, p := range between {
		assert.True(t, p.IsWireGuard(51820), "%v -> %v proto %d ports %d -> %d is not WireGuard", p.Src, p.Dst, p.Proto, p.SrcPort, p.DstPort)
	}
	assert.False(t, bytes.Contains(capture.Raw, []byte("naru94-mesh-answer")), "the answer crossed in the clear")
}
