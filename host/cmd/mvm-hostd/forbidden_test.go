package main

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/garamsh/mvmd/lib/wire"
)

func TestCheckForbidden_NeedsTheManagementPrefix(t *testing.T) {
	lan := wire.ForbiddenPrefixes{netip.MustParsePrefix("192.168.0.0/24")}
	assert.ErrorContains(t, checkForbidden(lan, ""), "--management-prefix")
	assert.NoError(t, checkForbidden(lan, "10.0.0.0/24"), "the control: with the table it is taken")
	assert.NoError(t, checkForbidden(nil, ""), "no forbidden prefix needs nothing")
}
