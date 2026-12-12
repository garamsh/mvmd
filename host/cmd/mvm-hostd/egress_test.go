package main

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/host/internal/network"
)

func TestGatewayForbidden_ASingleHostForbidsItsMachinePrefixes(t *testing.T) {
	// A single host has no management prefix and no mesh. Machine A at 10.77.0.5 is inside the
	// Machine prefix, so a gateway destination of Machine B that resolves to A is refused (#1025).
	forbidden, err := gatewayForbidden(nil, "", []string{"10.77.0.0/24"}, nil)
	require.NoError(t, err)
	got := forbidden()
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}, got)
	a := netip.MustParseAddr("10.77.0.5")
	assert.True(t, got[0].Contains(a), "Machine A's address is forbidden")
	assert.False(t, got[0].Contains(netip.MustParseAddr("10.79.2.1")), "control: an address outside the Machine prefix is not")
}

func TestGatewayForbidden_AnOrchHostForbidsItsPrefixesTheManagementPrefixAndTheMeshPool(t *testing.T) {
	mesh := &fakeMesh{}
	forbidden, err := gatewayForbidden(
		[]netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")}, "10.78.0.0/24",
		[]string{"10.77.1.0/24", "fd00:77::/64"}, meshForbidden(mesh))
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("10.77.1.0/24"), netip.MustParsePrefix("10.78.0.0/24"),
		netip.MustParsePrefix("192.168.0.0/24"), netip.MustParsePrefix("fd00:77::/64"),
	}, forbidden(), "before orch declares its mesh, the rest is forbidden, sorted")

	mesh.peers = []network.Peer{{Name: "node-2", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.77.2.0/24")}, Mesh: netip.MustParseAddr("100.64.0.2")}}
	got := forbidden()
	assert.Contains(t, got, netip.MustParsePrefix("10.77.2.0/24"), "another host's Machine prefix, read at the next call")
	assert.Contains(t, got, netip.MustParsePrefix("100.64.0.2/32"), "another host's mesh address, when orch declared no pool")

	mesh.pool = netip.MustParsePrefix("100.64.0.0/24")
	assert.Contains(t, forbidden(), mesh.pool, "the mesh pool orch declares")
}

// fakeMesh stands for the network manager's view of orch's mesh.
type fakeMesh struct {
	pool  netip.Prefix
	peers []network.Peer
}

func (m *fakeMesh) MeshPool() netip.Prefix { return m.pool }
func (m *fakeMesh) Peers() []network.Peer  { return m.peers }

func TestGatewayForbidden_MasksAndListsEachPrefixOnce(t *testing.T) {
	forbidden, err := gatewayForbidden(
		[]netip.Prefix{netip.MustParsePrefix("10.78.0.0/24")}, "10.78.0.1/24", []string{"10.77.0.1/24"}, nil)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("10.78.0.0/24")}, forbidden())
}

func TestGatewayForbidden_RefusesAPrefixItCannotRead(t *testing.T) {
	_, err := gatewayForbidden(nil, "10.78.0.0", nil, nil)
	assert.ErrorContains(t, err, "--management-prefix")
	_, err = gatewayForbidden(nil, "", []string{"no prefix"}, nil)
	assert.ErrorContains(t, err, "Machine prefix")
}
