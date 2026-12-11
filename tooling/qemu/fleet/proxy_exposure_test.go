//go:build qemu_real

package fleet_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/garamsh/mvmd/lib/orchapi"
	"github.com/garamsh/mvmd/lib/wire"
)

// The proxy exposure scenario (#388, naru ADR 0112 item 8, naru ADR 0117): both hosts run mvm-proxy with its
// TLS listener on proxyTLSPort, orch leases one proxy exposure's address to each, and the client on the
// LAN reaches each proxy through the address: on 443, which only the holder's redirect to proxyTLSPort
// takes to the proxy (it refuses the handshake for a name it has no route for, which is the
// answer), and on 80, its redirect to https. When one host stops, both addresses are held by the
// other within naru ADR 0085's grace, lease and skew. hostd's API, which listens on every address, is not
// reached through a leased one.
const (
	edgeA = "10.78.0.80"
	edgeB = "10.78.0.81"
	// noRoute is the alert the proxy refuses a handshake with while it has no route for the name.
	noRoute = "unrecognized_name"
)

// proxyHosts has every host but the LAN client's run mvm-proxy.
func proxyHosts(i int) bool { return i != lanClient }

// proxyExposureOf reads one proxy exposure with mvmctl; ok is false when orch does not show it.
func (f *fleet) proxyExposureOf(id string) (e orchapi.ProxyExposure, ok bool) {
	got := f.orch("proxy-exposure", "get", id)
	if got.Err != nil {
		return orchapi.ProxyExposure{}, false
	}
	return e, json.Unmarshal([]byte(got.Stdout), &e) == nil
}

func TestFleet_TwoProxyExposuresAreHeldByTwoProxyHostsAndBothByTheOneLeftWhenOneStops(t *testing.T) {
	targets := []string{
		"tls://" + edgeA + ":443", "tls://" + edgeB + ":443", "http://" + edgeA + ":80", "http://" + edgeB + ":80",
		"http://" + edgeA + ":81", "tls://" + nodeIP(2) + ":443", "tls://" + nodeIP(2) + ":" + proxyTLSPort,
		"tls://" + edgeA + ":" + wire.HostAPIPort, "tls://" + nodeIP(2) + ":" + wire.HostAPIPort,
	}
	f := newFleet(t, fleetOpts{controls: 1, hosts: 2, capture: true, lan: true, proxy: proxyHosts})
	f.startOrch()
	hostIDs := f.enrollAndAdmit("eu-1")
	h1, h2 := 2, 3
	f.lanProbes(lanClient, targets...)
	// A proxy host is a candidate only once the operator grants it the role (naru ADR 0119).
	for _, i := range []int{h1, h2} {
		f.must(f.orch("host", "grant-proxy", hostIDs[i]), "host grant-proxy")
	}
	node := map[string]int{hostIDs[h1]: h1, hostIDs[h2]: h2}
	f.must(f.orch("network", "apply", "-f", f.networkFile(netA, prefixA)), "network apply "+netA)
	f.must(f.orch("address-pool", "apply", "-f", f.file("pool.yaml", "name: lan\ncidrs: ["+lbPool+"]\nnetworks: ["+netA+"]\n")), "address-pool apply")
	for id, addr := range map[string]string{"edge-a": edgeA, "edge-b": edgeB} {
		f.must(f.orch("proxy-exposure", "apply", "-f", f.file(id+".yaml", "id: "+id+"\npool: lan\nrequestedAddress: "+addr+"\nports: [443, 80]\n")), "proxy-exposure apply "+id)
	}

	client := lanClient
	redirected := func(addr string) bool {
		return f.answerOf(client, "tls://"+addr+":443") == noRoute && f.answerOf(client, "http://"+addr+":80") == "308"
	}
	holds := func(i int, addr string) bool { return strings.Contains(f.lanLine(i, "lan-addr"), addr+"/32") }
	holders := func() (a, b string, ok bool) {
		ea, okA := f.proxyExposureOf("edge-a")
		eb, okB := f.proxyExposureOf("edge-b")
		return ea.Host, eb.Host, okA && okB && ea.Phase == orchapi.ExposureAnnounced && eb.Phase == orchapi.ExposureAnnounced
	}

	// Each address is announced by a host of its own, which holds it and redirects port 80 to its
	// proxy's redirect listener.
	var hostA, hostB string
	eventually(t, "each address is announced by a host of its own", func() bool {
		a, b, ok := holders()
		hostA, hostB = a, b
		return ok && a != b && node[a] != 0 && node[b] != 0
	})
	eventually(t, "the client reaches the proxy on 443 and is redirected to https on 80 through each address", func() bool { return redirected(edgeA) && redirected(edgeB) })
	assert.True(t, holds(node[hostA], edgeA) && !holds(node[hostA], edgeB), "the first host holds the first address alone")
	assert.True(t, holds(node[hostB], edgeB) && !holds(node[hostB], edgeA), "the second host holds the second address alone")
	assert.Equal(t, "fail", f.answerOf(client, "http://"+edgeA+":81"), "the control: a port the exposure does not carry is not redirected")
	assert.Equal(t, "fail", f.answerOf(client, "tls://"+nodeIP(2)+":443"), "the control: no proxy listens on 443, so 443 reached it only through the redirect")
	assert.Equal(t, noRoute, f.answerOf(client, "tls://"+nodeIP(2)+":"+proxyTLSPort), "and the proxy answers so on its own listener")
	assert.Equal(t, "fail", f.answerOf(client, "tls://"+edgeA+":"+wire.HostAPIPort), "hostd's API does not answer on a leased address (#437)")
	assert.NotContains(t, []string{"", "fail"}, f.answerOf(client, "tls://"+nodeIP(2)+":"+wire.HostAPIPort), "the control: it answers on the host's own")

	// The first host stops: both addresses are held by the other, and the client is redirected
	// through both again.
	f.node(node[hostA]).Stop()
	eventually(t, "both addresses are announced by the host left", func() bool {
		a, b, ok := holders()
		return ok && a == hostB && b == hostB
	})
	eventually(t, "the host left holds both and the client is redirected through each", func() bool {
		return holds(node[hostB], edgeA) && holds(node[hostB], edgeB) && redirected(edgeA) && redirected(edgeB)
	})
}
