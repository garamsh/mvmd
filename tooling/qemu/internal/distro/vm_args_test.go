package distro

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestQemuArgs_TheHarnessNICIsRestrictedAndForwardsOnlySSHAndTheInputsAreReadOnly(t *testing.T) {
	spec := Spec{Seed: Seed{Hostname: "node-2", Index: 2}, Dir: "/tmp/x", Inputs: "/tmp/inputs.img", Mcast: "230.78.0.1:5000"}

	args := strings.Join(qemuArgs(spec, disks{root: "/tmp/x/root.qcow2", state: "/tmp/x/state.img", seed: "/tmp/x/seed.iso"}, 2222), " ")

	assert.Contains(t, args, "user,id=net1,restrict=on,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:2222-10.0.2.15:22 ")
	assert.Equal(t, 1, strings.Count(args, "hostfwd="), "the one forward is SSH's")
	assert.Contains(t, args, "socket,id=net0,mcast=230.78.0.1:5000,localaddr=127.0.0.1")
	assert.Contains(t, args, "mac=02:00:00:00:00:02")
	assert.Contains(t, args, "if=none,id=inputs,format=raw,readonly=on,file=/tmp/inputs.img")
	assert.Contains(t, args, "-cpu host", "a VMM in the host needs the CPU's virtualization")
	assert.NotContains(t, args, "filter-dump")
	assert.Contains(t, args, "-m 3072")

	spec.Capture, spec.MemoryMiB = true, 4096
	captured := strings.Join(qemuArgs(spec, disks{}, 2222), " ")
	assert.Contains(t, captured, "filter-dump,id=cap0,netdev=net0,file=/tmp/x/net0.pcap")
	assert.Contains(t, captured, "-m 4096")
}
