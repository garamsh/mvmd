package layout_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheck_RefusesAClientAuthorityThatIsNotACertificate(t *testing.T) {
	n, _ := hostNode(t)
	n.Host.ClientCA = "not a certificate"

	err := n.Check()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a PEM certificate")
}
