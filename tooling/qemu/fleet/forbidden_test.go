//go:build qemu_real

package fleet_test

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/tooling/qemu/internal/distro"
)

// The forbidden-prefix scenario (#968, ADR 0088): a host's --forbidden-prefix keeps every Machine of
// it off the prefix, one created before the setting included, and its host API refuses a create
// whose egress rule overlaps it. The fleet network is the management prefix, which no Machine
// reaches already, so the scenario gives the second host two more prefixes on its fleet NIC: the
// "LAN" (lanPrefix), which the first host forbids, and the "internet" (outsidePrefix), which it
// does not, and routes both from the first host by the fleet NIC. A Machine on the first host,
// created with an egress rule that holds both, dials the second host's API port at an address of
// each: before the setting it reaches both; after hostd restarts with --forbidden-prefix it reaches
// only the one outside, and the forward chain counts the other.
//
// Only the direct path is checked here: a Machine's connection through the egress gateway needs
// hostd to set the gateway's table (#941) and the egress fleet scenario (#945).
const (
	lanPrefix     = "10.79.0.0/24"
	outsidePrefix = "10.79.1.0/24"
	// lanAddr and outsideAddr are the second host's addresses in each.
	lanAddr, outsideAddr = "10.79.0.1", "10.79.1.1"
	// forbiddenRule is the comment of the forward chain's rule that drops a Machine's packet to a
	// forbidden prefix, as naru-nftprobe prints it.
	forbiddenRule = "a_Machine_to_a_forbidden_prefix"
)

// machineVMWith creates on host i a microVM on no network, as the reconciler creates a Machine's,
// with an ingress that admits the host's gateway to the probe's port and the egress rules given,
// and returns the host API's refusal, if any, and the microVM's address once it runs.
func (f *fleet) machineVMWith(i int, name string, egress ...map[string]any) (result, string) {
	t := f.t
	gateway := fmt.Sprintf("10.77.%d.1/32", i)
	body, err := json.Marshal(map[string]any{
		"name": name, "image": image.Repository + "@" + image.Digest,
		"cpu": 1, "memory": 256 << 20, "rootDiskBytes": 1 << 30,
		"networkPolicy": map[string]any{
			"ingress": []map[string]any{{"prefix": gateway, "protocol": "tcp", "ports": []map[string]any{{"first": 8080, "last": 8080}}}},
			"egress":  egress,
		},
	})
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), name+".json")
	require.NoError(t, os.WriteFile(file, body, 0o600))
	res := f.hostCtl(i, "microvm", "create", "-f", file)
	if res.Err != nil {
		return res, ""
	}
	var ip string
	eventually(t, name+" runs and has an address", func() bool {
		r := f.hostCtl(i, "microvm", "get", name)
		var vm struct {
			State     string   `json:"state"`
			Addresses []string `json:"addresses"`
		}
		if r.Err != nil || json.Unmarshal([]byte(r.Stdout), &vm) != nil || vm.State != "running" || len(vm.Addresses) == 0 {
			return false
		}
		ip = strings.SplitN(vm.Addresses[0], "/", 2)[0]
		return true
	})
	return res, ip
}

func anyTo(prefix string) map[string]any { return map[string]any{"prefix": prefix, "protocol": "any"} }

func TestFleet_AMachineReachesNoForbiddenPrefixOfItsHostAndAnEgressRuleOverlappingOneIsRefused(t *testing.T) {
	machineHost, lanHost := 2, 3
	f := newFleet(t, fleetOpts{controls: 1, hosts: 2, vmMiB: 1024})
	f.startOrch()
	f.enrollAndAdmit("eu-1")
	f.runProbe(machineHost, nftProbe)

	// The second host holds an address of the LAN and one outside it; the first routes both to it.
	f.sh(lanHost, fmt.Sprintf("ip address add %s/24 dev %s && ip address add %s/24 dev %s", lanAddr, distro.FleetNIC, outsideAddr, distro.FleetNIC))
	f.sh(machineHost, fmt.Sprintf("ip route add %s dev %s && ip route add %s dev %s", lanPrefix, distro.FleetNIC, outsidePrefix, distro.FleetNIC))

	// A Machine created before the setting, whose egress rule holds both prefixes.
	res, ip := f.machineVMWith(machineHost, "early", anyTo("10.79.0.0/16"))
	require.NoError(t, res.Err, "microvm create early: %s", res.Stderr)
	vm := netVM{name: "early", ip: ip, host: machineHost, base: "http://" + f.forwardTo(machineHost, net.JoinHostPort(ip, probePort))}
	lan, outside := net.JoinHostPort(lanAddr, hostPort), net.JoinHostPort(outsideAddr, hostPort)
	eventually(t, "before the setting the Machine reaches the LAN's address", func() bool { return vm.dials(t, lan) })
	require.True(t, vm.dials(t, outside), "and the one outside it")

	// hostd restarts with the LAN forbidden, as an operator sets it in /etc/mvmd/mvm-hostd.env.
	args := append(f.hostdArgs(machineHost), "--forbidden-prefix="+lanPrefix)
	f.put(machineHost, "/etc/mvmd/mvm-hostd.env", 0o644, "root", "MVM_HOSTD_ARGS="+strings.Join(args, " ")+"\n")
	f.sh(machineHost, "systemctl restart mvm-hostd.service")
	eventually(t, "the forward chain holds the rule for the forbidden prefix", func() bool {
		return strings.Contains(f.probeLine(machineHost, nftProbe, "nft"), forbiddenRule+"=")
	})
	before := f.counter(machineHost, forbiddenRule)
	assert.False(t, vm.dials(t, lan), "the Machine created before the setting reaches the LAN no more")
	eventually(t, "the forward chain counts the Machine's dial to the LAN", func() bool {
		return f.counter(machineHost, forbiddenRule) > before
	})
	assert.True(t, vm.dials(t, outside), "the control: it still reaches the address outside the LAN")

	// The host API refuses a new Machine whose egress rule overlaps the LAN, and creates one whose
	// rule is outside it.
	for _, rule := range []string{"10.79.0.0/16", lanPrefix, "0.0.0.0/0"} {
		res, _ := f.machineVMWith(machineHost, "refused", anyTo(rule))
		require.Error(t, res.Err, "a create whose egress rule is %s", rule)
		assert.Contains(t, res.Stderr, "422", "refused as egress-forbidden: %s", res.Stderr)
		assert.Contains(t, res.Stderr, lanPrefix, "naming the forbidden prefix")
	}
	res, _ = f.machineVMWith(machineHost, "outside", anyTo(outsidePrefix))
	require.NoError(t, res.Err, "the control: a rule outside the LAN is created: %s", res.Stderr)
}
