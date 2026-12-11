package identity_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/garamsh/mvmd/lib/identity"
)

func TestIsNodeNameTakesAnAddressOrADNSNameWithNoWildcard(t *testing.T) {
	for _, name := range []string{"192.0.2.10", "2001:db8::1", "control-1", "control-1.example", "a." + strings.Repeat("b", 63)} {
		assert.True(t, identity.IsNodeName(name), name)
	}
	for _, name := range []string{"", "*.example", "*", "-control", "control-", "control_1", "a..b", "control.", strings.Repeat("b", 64), strings.Repeat("a.", 127) + "aa", "192.0.2.10:80", "control 1"} {
		assert.False(t, identity.IsNodeName(name), name)
	}
}
