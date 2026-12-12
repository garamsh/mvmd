package wire_test

import (
	"flag"
	"io"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/wire"
)

func TestForbiddenPrefixes_TakesRepeatedMaskedPrefixesOfBothFamilies(t *testing.T) {
	var f wire.ForbiddenPrefixes
	fs := flag.NewFlagSet("mvm-hostd", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Var(&f, "forbidden-prefix", "")
	require.NoError(t, fs.Parse([]string{"--forbidden-prefix=192.168.0.0/24", "--forbidden-prefix", "fd12:3456:789a::/48", "--forbidden-prefix=192.168.0.0/24"}))
	assert.Equal(t, wire.ForbiddenPrefixes{netip.MustParsePrefix("192.168.0.0/24"), netip.MustParsePrefix("fd12:3456:789a::/48")}, f, "in the order given, a repeat kept once")
	assert.Equal(t, "192.168.0.0/24,fd12:3456:789a::/48", f.String())

	for _, bad := range []string{"192.168.0.1/24", "fd12:3456:789a::1/48", "192.168.0.0", "lan"} {
		var g wire.ForbiddenPrefixes
		require.Error(t, g.Set(bad), bad)
		assert.Empty(t, g, "%s forbids nothing", bad)
	}
	assert.ErrorContains(t, (&wire.ForbiddenPrefixes{}).Set("192.168.0.1/24"), "192.168.0.0/24", "the refusal names the masked prefix meant")
	assert.ErrorContains(t, (&wire.ForbiddenPrefixes{}).Set("::ffff:10.0.0.0/104"), "write 10.0.0.0/8",
		"an IPv4-mapped prefix, which would contain no IPv4 address, is refused naming the IPv4 prefix meant")
	assert.Error(t, (&wire.ForbiddenPrefixes{}).Set("::ffff:0.0.0.0/95"), "and so is one past the mapped range")
}
