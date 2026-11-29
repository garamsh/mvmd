package client_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/naructl/internal/client"
)

func TestAddressPort_TheNodeAPIKeepsItsDefault(t *testing.T) {
	a, err := client.Address("192.168.0.10")
	require.NoError(t, err)
	assert.Equal(t, "192.168.0.10:50000", a)
	a, err = client.AddressPort("192.168.0.10", "7443")
	require.NoError(t, err)
	assert.Equal(t, "192.168.0.10:7443", a)
}
