package api

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/host/internal/network"
	"github.com/garamsh/mvmd/lib/hostapi"
)

const keyOne = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestNetwork_DeclareListGetDelete(t *testing.T) {
	e := start(t)
	p := e.as(t, ProvisionerOrganization)
	r := e.as(t, ReaderOrganization)

	code, b := e.do(t, p, "PUT", "/v1/networks/a", hostapi.NetworkRequest{Prefix: "10.1.0.0/16", APIEndpoint: "10.1.0.2"})
	require.Equal(t, 200, code, string(b))
	assert.Contains(t, e.nft.ruleset(), "ip saddr @net_a ip daddr @net_a accept")
	assert.Contains(t, e.nft.ruleset(), "ip saddr 172.16.0.0/24 ip daddr 10.1.0.2 accept", "management reaches the API endpoint")

	code, b = e.do(t, r, "GET", "/v1/networks", nil)
	require.Equal(t, 200, code, string(b))
	var list struct{ Networks []hostapi.Network }
	require.NoError(t, json.Unmarshal(b, &list))
	assert.Equal(t, []hostapi.Network{{Name: "a", Prefix: "10.1.0.0/16", APIEndpoint: "10.1.0.2", RemoteMembers: []string{}}}, list.Networks)

	code, b = e.do(t, r, "GET", "/v1/networks/a", nil)
	require.Equal(t, 200, code, string(b))

	code, _ = e.do(t, p, "PUT", "/v1/networks/b", hostapi.NetworkRequest{Prefix: "10.2.0.0/16"})
	require.Equal(t, 200, code)
	assert.Contains(t, e.nft.ruleset(), "ip saddr @net_a ip daddr @networks counter drop", "a network does not reach another")

	code, _ = e.do(t, p, "DELETE", "/v1/networks/b", nil)
	assert.Equal(t, 204, code)
	assert.NotContains(t, e.nft.ruleset(), "10.2.0.0/16")
	code, _ = e.do(t, p, "DELETE", "/v1/networks/b", nil)
	assert.Equal(t, 204, code, "an absent network is 204")
	code, _ = e.do(t, r, "GET", "/v1/networks/b", nil)
	assert.Equal(t, 404, code)
}

func TestNetwork_Refusals(t *testing.T) {
	e := start(t)
	p := e.as(t, ProvisionerOrganization)
	code, _ := e.do(t, p, "PUT", "/v1/networks/a", hostapi.NetworkRequest{Prefix: "10.1.0.0/16"})
	require.Equal(t, 200, code)

	for name, tc := range map[string]struct {
		path string
		body hostapi.NetworkRequest
		want int
	}{
		"overlap":          {"/v1/networks/b", hostapi.NetworkRequest{Prefix: "10.1.4.0/24"}, 409},
		"not a prefix":     {"/v1/networks/b", hostapi.NetworkRequest{Prefix: "ten"}, 422},
		"not masked":       {"/v1/networks/b", hostapi.NetworkRequest{Prefix: "10.2.0.1/16"}, 422},
		"too small":        {"/v1/networks/b", hostapi.NetworkRequest{Prefix: "10.2.0.0/30"}, 422},
		"ipv6":             {"/v1/networks/b", hostapi.NetworkRequest{Prefix: "fd00::/16"}, 422},
		"endpoint outside": {"/v1/networks/b", hostapi.NetworkRequest{Prefix: "10.2.0.0/16", APIEndpoint: "10.9.0.1"}, 422},
		"bad name":         {"/v1/networks/B_", hostapi.NetworkRequest{Prefix: "10.2.0.0/16"}, 422},
		"remote /0":        {"/v1/networks/b", hostapi.NetworkRequest{Prefix: "10.2.0.0/16", RemoteMembers: []string{"0.0.0.0/0"}}, 422},
		"remote /7":        {"/v1/networks/b", hostapi.NetworkRequest{Prefix: "10.2.0.0/16", RemoteMembers: []string{"10.0.0.0/7"}}, 422},
	} {
		code, b := e.do(t, p, "PUT", tc.path, tc.body)
		assert.Equal(t, tc.want, code, "%s: %s", name, b)
	}
	assert.Len(t, e.nets.Networks(), 1, "a refused network is not kept")

	code, b := e.do(t, p, "PUT", "/v1/networks/b", hostapi.NetworkRequest{Prefix: "10.2.0.0/16", RemoteMembers: []string{"11.0.0.0/8"}})
	assert.Equal(t, 200, code, "the bound itself is accepted: %s", b)
}

func TestNetwork_RolesAndAHostWithoutNetworks(t *testing.T) {
	e := start(t)
	r := e.as(t, ReaderOrganization)
	code, _ := e.do(t, r, "PUT", "/v1/networks/a", hostapi.NetworkRequest{Prefix: "10.1.0.0/16"})
	assert.Equal(t, 403, code, "a reader declares nothing")
	code, _ = e.do(t, r, "PUT", "/v1/peers", hostapi.PeersRequest{})
	assert.Equal(t, 403, code)
	code, _ = e.do(t, r, "DELETE", "/v1/networks/a", nil)
	assert.Equal(t, 403, code)
	assert.Empty(t, e.nft.calls, "a refused request reached the host")

	none := startEnv(t, netip.MustParseAddr("10.1.0.1"), false)
	p := none.as(t, ProvisionerOrganization)
	code, _ = none.do(t, p, "PUT", "/v1/networks/a", hostapi.NetworkRequest{Prefix: "10.1.0.0/16"})
	assert.Equal(t, 501, code)
	code, _ = none.do(t, p, "GET", "/v1/peers", nil)
	assert.Equal(t, 501, code)
	body := createBody()
	body["network"] = "a"
	code, _ = none.do(t, p, "POST", "/v1/microvms", body)
	assert.Equal(t, 501, code, "a microVM is not created on a network the host does not have")
	assert.NotContains(t, none.rt.calls, "create web")
}

func TestNetwork_AMicroVMIsAttachedAtCreateAndDetachedAtDelete(t *testing.T) {
	e := start(t)
	p := e.as(t, ProvisionerOrganization)
	code, _ := e.do(t, p, "PUT", "/v1/networks/a", hostapi.NetworkRequest{Prefix: "10.1.0.0/16"})
	require.Equal(t, 200, code)
	assert.NotContains(t, e.nft.ruleset(), "10.1.0.5", "no member yet")

	body := createBody()
	body["network"] = "a"
	code, b := e.do(t, p, "POST", "/v1/microvms", body)
	require.Equal(t, 201, code, string(b))
	assert.Contains(t, e.nft.ruleset(), "elements = { 10.1.0.0/16 }", "the address mvmd gave is in the prefix already")
	assert.Equal(t, []network.Member{{Network: "a", Address: netip.MustParseAddr("10.1.0.5")}}, e.nets.Members())

	code, _ = e.do(t, p, "DELETE", "/v1/microvms/web", nil)
	require.Equal(t, 204, code)
	assert.NotContains(t, e.nft.ruleset(), "10.1.0.5", "a deleted microVM's address is not a known source")
}

func TestNetwork_ACreateThatCannotAttachIsRefusedAndRemoved(t *testing.T) {
	e := start(t)
	p := e.as(t, ProvisionerOrganization)
	body := createBody()
	body["network"] = "nowhere"
	code, b := e.do(t, p, "POST", "/v1/microvms", body)
	assert.Equal(t, 422, code, string(b))
	assert.NotContains(t, e.rt.calls, "create web", "an undeclared network is refused before mvmd is called")

	// The address mvmd gives (10.1.0.5) need not be inside the prefix.
	code, _ = e.do(t, p, "PUT", "/v1/networks/far", hostapi.NetworkRequest{Prefix: "10.9.0.0/16"})
	require.Equal(t, 200, code)
	body["network"] = "far"
	code, b = e.do(t, p, "POST", "/v1/microvms", body)
	assert.Equal(t, 201, code, string(b))
	assert.Equal(t, []network.Member{{Network: "far", Address: netip.MustParseAddr("10.1.0.5")}}, e.nets.Members())
}

// The host routes no prefix to a microVM (naru ADR 0114): a request that names one is refused as any
// field the request does not have is, before mvmd is called.
func TestMicroVM_ARequestThatNamesAPodPrefixIsRefusedBeforeMvmdIsCalled(t *testing.T) {
	e := start(t)
	p := e.as(t, ProvisionerOrganization)
	code, _ := e.do(t, p, "PUT", "/v1/networks/a", hostapi.NetworkRequest{Prefix: "10.1.0.0/16"})
	require.Equal(t, 200, code)
	body := osBody()
	body["network"] = "a"
	body["podPrefix"] = "10.1.7.0/24"
	code, b := e.do(t, p, "POST", "/v1/microvms", body)
	assert.Equal(t, 400, code, string(b))
	assert.NotContains(t, e.rt.calls, "createMachine web", "refused before mvmd is called")

	delete(body, "podPrefix")
	code, b = e.do(t, p, "POST", "/v1/microvms", body)
	assert.Equal(t, 201, code, string(b))
}

func TestPeers_SetGetAndRefusals(t *testing.T) {
	e := start(t)
	p := e.as(t, ProvisionerOrganization)
	r := e.as(t, ReaderOrganization)
	peers := []hostapi.Peer{
		{Name: "h2", PublicKey: keyOne, Endpoint: "192.0.2.2:51820", Prefixes: []string{"10.1.1.0/24", "10.2.0.0/24"}},
	}
	code, b := e.do(t, p, "PUT", "/v1/peers", hostapi.PeersRequest{Peers: peers})
	require.Equal(t, 200, code, string(b))
	var got hostapi.PeersRequest
	require.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, peers, got.Peers)

	assert.Equal(t, []network.Peer{{Name: "h2", PublicKey: keyOne, Endpoint: netip.MustParseAddrPort("192.0.2.2:51820"), Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.1.0/24"), netip.MustParsePrefix("10.2.0.0/24")}}}, e.tunnel.peers,
		"the tunnel is given the peer with only the prefixes it holds")
	for _, c := range e.nft.calls {
		assert.NotEqual(t, "wg", c[0], "the host no longer runs wg")
	}

	code, b = e.do(t, r, "GET", "/v1/peers", nil)
	require.Equal(t, 200, code, string(b))

	for name, bad := range map[string][]hostapi.Peer{
		"short key":       {{PublicKey: "abc", Prefixes: []string{}}},
		"duplicate key":   {{PublicKey: keyOne}, {PublicKey: keyOne}},
		"bad endpoint":    {{PublicKey: keyOne, Endpoint: "nope"}},
		"unmasked":        {{PublicKey: keyOne, Prefixes: []string{"10.1.1.1/24"}}},
		"held by two":     {{PublicKey: keyOne, Prefixes: []string{"10.1.1.0/24"}}, {PublicKey: "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Prefixes: []string{"10.1.1.0/24"}}},
		"not a prefix":    {{PublicKey: keyOne, Prefixes: []string{"x"}}},
		"ipv6 allowed ip": {{PublicKey: keyOne, Prefixes: []string{"fd00::/64"}}},
		"/0":              {{PublicKey: keyOne, Prefixes: []string{"0.0.0.0/0"}}},
		"wider than /8":   {{PublicKey: keyOne, Prefixes: []string{"10.0.0.0/7"}}},
	} {
		code, b := e.do(t, p, "PUT", "/v1/peers", hostapi.PeersRequest{Peers: bad})
		assert.Equal(t, 422, code, "%s: %s", name, b)
	}
	code, b = e.do(t, p, "PUT", "/v1/peers", hostapi.PeersRequest{Peers: []hostapi.Peer{{PublicKey: keyOne, Prefixes: []string{"11.0.0.0/8"}}}})
	assert.Equal(t, 200, code, "the bound itself is accepted: %s", b)
}

func TestPeers_AProxyPeersMeshAddressAloneReachesTheMicroVMs(t *testing.T) {
	e := start(t)
	p := e.as(t, ProvisionerOrganization)
	const keyTwo = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	req := hostapi.PeersRequest{MeshAddress: "10.99.0.1", Peers: []hostapi.Peer{
		{Name: "h2", PublicKey: keyOne, Prefixes: []string{"10.1.1.0/24"}, MeshAddress: "10.99.0.2", Proxy: true},
		{Name: "h3", PublicKey: keyTwo, Prefixes: []string{"10.1.2.0/24"}, MeshAddress: "10.99.0.3"},
	}}
	code, b := e.do(t, p, "PUT", "/v1/peers", req)
	require.Equal(t, 200, code, string(b))
	var got hostapi.PeersRequest
	require.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, req.Peers, got.Peers, "each peer's proxy flag reads back")
	rules := e.nft.ruleset()
	assert.Contains(t, rules, "ip saddr @mesh_proxies oifname \"tap*\" accept")
	assert.Contains(t, rules, "elements = { 10.99.0.2 }", "the proxy peer's mesh address")
	assert.Contains(t, rules, "elements = { 10.99.0.2, 10.99.0.3 }", "and every peer's")

	req.Peers[0].Proxy = false
	code, b = e.do(t, p, "PUT", "/v1/peers", req)
	require.Equal(t, 200, code, string(b))
	assert.NotContains(t, e.nft.ruleset(), "mesh_proxies", "a proxy that goes takes its address out of the set")

	code, b = e.do(t, p, "PUT", "/v1/peers", hostapi.PeersRequest{Peers: []hostapi.Peer{{PublicKey: keyOne, Proxy: true}}})
	assert.Equal(t, 422, code, "a proxy with no mesh address: %s", b)
	assert.Contains(t, string(b), "peers.proxy")
}

func TestPeers_TheMeshPoolIsDroppedWholeAndReadsBack(t *testing.T) {
	e := start(t)
	p := e.as(t, ProvisionerOrganization)
	req := hostapi.PeersRequest{MeshAddress: "10.99.0.1", MeshPool: "10.99.0.0/24", Peers: []hostapi.Peer{
		{Name: "h2", PublicKey: keyOne, Prefixes: []string{"10.1.1.0/24"}, MeshAddress: "10.99.0.2", Proxy: true},
	}}
	code, b := e.do(t, p, "PUT", "/v1/peers", req)
	require.Equal(t, 200, code, string(b))
	var got hostapi.PeersRequest
	require.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, "10.99.0.0/24", got.MeshPool)
	assert.Contains(t, e.nft.ruleset(), "ip saddr 10.99.0.0/24 counter drop comment \"a host to a microVM\"")

	for _, pool := range []string{"10.99.0.1/24", "fd00::/64", "10.0.0.0/4", "nonsense"} {
		req.MeshPool = pool
		code, b = e.do(t, p, "PUT", "/v1/peers", req)
		assert.Equal(t, 422, code, "%s: %s", pool, b)
		assert.Contains(t, string(b), "meshPool", pool)
	}
	assert.Contains(t, e.nft.ruleset(), "ip saddr 10.99.0.0/24 counter drop", "a refused pool replaces nothing")
}

func TestPeers_TheMeshAddressesReachTheTunnelAndTheTunnelReportsTheHosts(t *testing.T) {
	e := start(t)
	p := e.as(t, ProvisionerOrganization)
	r := e.as(t, ReaderOrganization)
	const keyTwo = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	req := hostapi.PeersRequest{MeshAddress: "10.99.0.1", Peers: []hostapi.Peer{
		{Name: "h2", PublicKey: keyOne, Prefixes: []string{"10.1.1.0/24"}, MeshAddress: "10.99.0.2"},
		{Name: "h3", PublicKey: keyTwo, Prefixes: []string{"10.1.2.0/24"}},
	}}
	code, b := e.do(t, p, "PUT", "/v1/peers", req)
	require.Equal(t, 200, code, string(b))
	var got hostapi.PeersRequest
	require.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, "10.99.0.1", got.MeshAddress)
	assert.Equal(t, req.Peers, got.Peers, "a peer with no mesh address keeps none")

	assert.Equal(t, netip.MustParseAddr("10.99.0.1"), e.tunnel.mesh, "the tunnel is given the host's mesh address")
	require.Len(t, e.tunnel.peers, 2)
	assert.Equal(t, netip.MustParseAddr("10.99.0.2"), e.tunnel.peers[0].Mesh, "and the peer's")

	code, b = e.do(t, r, "GET", "/v1/tunnel", nil)
	require.Equal(t, 200, code, string(b))
	var tun hostapi.Tunnel
	require.NoError(t, json.Unmarshal(b, &tun))
	assert.Equal(t, "10.99.0.1", tun.MeshAddress, "GET /v1/tunnel shows the mesh address")
	code, b = e.do(t, r, "GET", "/v1/peers", nil)
	require.Equal(t, 200, code, string(b))
	require.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, "10.99.0.1", got.MeshAddress)

	for name, bad := range map[string]hostapi.PeersRequest{
		"own not an address":     {MeshAddress: "10.99.0.1/32"},
		"own IPv6":               {MeshAddress: "fd00::1"},
		"own unspecified":        {MeshAddress: "0.0.0.0"},
		"own loopback":           {MeshAddress: "127.0.0.1"},
		"peer not an address":    {Peers: []hostapi.Peer{{PublicKey: keyOne, MeshAddress: "x"}}},
		"peer holds the host's":  {MeshAddress: "10.99.0.1", Peers: []hostapi.Peer{{PublicKey: keyOne, MeshAddress: "10.99.0.1"}}},
		"two peers hold one":     {Peers: []hostapi.Peer{{PublicKey: keyOne, MeshAddress: "10.99.0.2"}, {PublicKey: keyTwo, MeshAddress: "10.99.0.2"}}},
		"another peer's prefix":  {Peers: []hostapi.Peer{{PublicKey: keyOne, Prefixes: []string{"10.99.0.2/32"}}, {PublicKey: keyTwo, MeshAddress: "10.99.0.2"}}},
		"the host's as a prefix": {MeshAddress: "10.99.0.1", Peers: []hostapi.Peer{{PublicKey: keyOne, Prefixes: []string{"10.99.0.1/32"}}}},
	} {
		code, b := e.do(t, p, "PUT", "/v1/peers", bad)
		assert.Equal(t, 422, code, "%s: %s", name, b)
	}
	assert.Equal(t, netip.MustParseAddr("10.99.0.1"), e.tunnel.mesh, "a refused declaration changes nothing")

	code, b = e.do(t, p, "PUT", "/v1/peers", hostapi.PeersRequest{Peers: []hostapi.Peer{{PublicKey: keyOne, MeshAddress: "10.99.0.2"}}})
	require.Equal(t, 200, code, "the control: a declaration without the host's own is accepted: %s", b)
	assert.False(t, e.tunnel.mesh.IsValid(), "and leaves the interface with no mesh address")
}
