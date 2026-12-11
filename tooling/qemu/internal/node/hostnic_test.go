package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func qemuLine(t *testing.T, c Config) string {
	t.Helper()
	spec := Spec{Config: c}
	spec.Dir, spec.Disk, spec.Mcast = t.TempDir(), filepath.Join(t.TempDir(), "naru.img"), "230.78.0.1:5000"
	require.NoError(t, os.WriteFile(spec.Disk, []byte("disk"), 0o644))
	args, err := qemuArgs(spec, "naru15-node-1", "cidata.img", "data.img", "console.log")
	require.NoError(t, err)
	return strings.Join(args, " ")
}

func TestQemuArgs_TheHostNICForwardsLoopbackToTheNodesAPIs(t *testing.T) {
	c := cfg(1, 2, false)
	c.HostNIC, c.APIHostPort, c.HostAPIHostPort = true, 41234, 41236

	line := qemuLine(t, c)

	assert.Contains(t, line, "-netdev user,id=net1,restrict=on,hostfwd=tcp:127.0.0.1:41234-10.0.2.15:50000,hostfwd=tcp:127.0.0.1:41236-10.0.2.15:7443")
	assert.Contains(t, line, "virtio-net-pci,netdev=net1,mac=02:00:00:01:00:01")
}

func TestQemuArgs_ARouteHostPortForwardsLoopbackToTheRouteOnTheHostNIC(t *testing.T) {
	c := cfg(1, 2, false)
	c.HostNIC, c.RouteHostPort = true, 41235

	assert.Contains(t, qemuLine(t, c), ",hostfwd=tcp:127.0.0.1:41235-10.0.2.15:7480")

	c.RouteHostPort = 0
	assert.NotContains(t, qemuLine(t, c), "7480")
}

func TestQemuArgs_ExtraForwardsReachMorePortsOfTheHostNICAndCaptureDumpsTheSharedNetwork(t *testing.T) {
	c := cfg(1, 2, false)
	c.HostNIC, c.ExtraForwards = true, []Forward{{HostPort: 41300, GuestPort: "7500"}, {HostPort: 41301, GuestPort: "9102"}}

	line := qemuLine(t, c)

	assert.Contains(t, line, ",hostfwd=tcp:127.0.0.1:41300-10.0.2.15:7500,hostfwd=tcp:127.0.0.1:41301-10.0.2.15:9102")
	assert.NotContains(t, line, "filter-dump", "no capture is asked for")

	spec := Spec{Config: c, Capture: true}
	spec.Dir, spec.Disk, spec.Mcast = t.TempDir(), filepath.Join(t.TempDir(), "naru.img"), "230.78.0.1:5000"
	require.NoError(t, os.WriteFile(spec.Disk, []byte("disk"), 0o644))
	args, err := qemuArgs(spec, "naru15-node-1", "cidata.img", "data.img", "console.log")
	require.NoError(t, err)
	assert.Contains(t, strings.Join(args, " "), "-object filter-dump,id=cap0,netdev=net0,file="+CapturePath(spec.Dir))
}

func TestQemuArgs_ANodeWithoutAHostNICHasOneNIC(t *testing.T) {
	assert.NotContains(t, qemuLine(t, cfg(2, 2, false)), "net1")
}

func TestQemuArgs_AHostReachNICIsNotRestricted(t *testing.T) {
	c := cfg(1, 2, false)
	c.HostNIC, c.HostReach, c.APIHostPort = true, true, 41234

	line := qemuLine(t, c)

	assert.Contains(t, line, "-netdev user,id=net1,hostfwd=tcp:127.0.0.1:41234-10.0.2.15:50000")
	assert.NotContains(t, line, "restrict")
}

func TestQemuArgs_AMemoryOfTheConfigReplacesTheDefault(t *testing.T) {
	c := cfg(1, 2, false)

	assert.Contains(t, qemuLine(t, c), "-m 3072 ")
	c.MemoryMiB = 4096
	assert.Contains(t, qemuLine(t, c), "-m 4096 ")
}

func TestQemuArgs_ARTCBaseStartsTheNodesClockAtThatDate(t *testing.T) {
	spec := Spec{Config: cfg(1, 1, false), RTCBase: "2021-03-04T05:06:07"}
	spec.Dir, spec.Disk, spec.Mcast = t.TempDir(), filepath.Join(t.TempDir(), "naru.img"), "230.78.0.1:5000"
	require.NoError(t, os.WriteFile(spec.Disk, []byte("disk"), 0o644))

	args, err := qemuArgs(spec, "naru15-node-1", "cidata.img", "data.img", "console.log")

	require.NoError(t, err)
	assert.Contains(t, strings.Join(args, " "), "-rtc base=2021-03-04T05:06:07,clock=vm")
	assert.Contains(t, strings.Join(args, " "), "-cpu host,-kvmclock")
	assert.NotContains(t, qemuLine(t, cfg(1, 1, false)), "-rtc")
	assert.NotContains(t, qemuLine(t, cfg(1, 1, false)), "kvmclock")
}

func TestFreePort_NeverReturnsAPortTwiceAndDrawsBelowTheEphemeralRange(t *testing.T) {
	seen := map[int]bool{}
	for range 2000 {
		port, err := freePort()
		require.NoError(t, err)
		require.False(t, seen[port], "port %d returned twice", port)
		require.Less(t, port, belowEphemeral, "a port of the ephemeral range")
		seen[port] = true
	}
}
