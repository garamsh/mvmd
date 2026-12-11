package main

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/identity"
)

// A single host that runs a proxy admits it at the Machines' services by the gateway, so it needs
// one; a single host without a proxy admits nothing there and needs none.
func TestCheckSingleHost_RefusesAProxyWithNoGateway(t *testing.T) {
	revocations := &identity.RevocationList{}
	gateway := netip.MustParseAddr("10.77.0.1")

	err := checkSingleHost("", revocations, true, netip.Addr{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--machine-gateway")

	assert.NoError(t, checkSingleHost("", revocations, true, gateway), "control: the same host with a gateway starts")
	assert.NoError(t, checkSingleHost("", revocations, false, netip.Addr{}), "a host with no proxy needs no gateway")
}
