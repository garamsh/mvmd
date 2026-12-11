package machineapitest

import (
	"errors"
	"net/http"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/machineapi"
)

// ForbiddenEgress checks the prefixes the server forbids every Machine (spec release 5): a create
// whose egress rule is the forbidden prefix, lies inside it or holds it is 422 egress-forbidden
// naming the rule and the prefix, and makes no Machine; the same spec with a rule outside it is
// created.
func ForbiddenEgress(t *testing.T, c Config) {
	c = c.check(t)
	require.True(t, c.Forbidden.IsValid(), "Config.Forbidden")
	f := c.Forbidden.Masked()
	all := netip.MustParsePrefix("0.0.0.0/0")
	if f.Addr().Is6() {
		all = netip.MustParsePrefix("::/0")
	}
	inside := netip.PrefixFrom(f.Addr(), f.Addr().BitLen())
	outside := netip.MustParsePrefix("198.51.100.0/24")
	require.False(t, outside.Overlaps(f), "the setup: the control's prefix %s is outside %s", outside, f)

	with := func(p netip.Prefix) machineapi.Spec {
		spec := c.Spec
		spec.NetworkPolicy.Egress = append(append([]machineapi.Rule{}, c.Spec.NetworkPolicy.Egress...), machineapi.Rule{Prefix: p.String(), Protocol: "tcp", Ports: []machineapi.PortRange{{First: 443, Last: 443}}})
		return spec
	}
	for _, p := range []netip.Prefix{f, inside, all} {
		name := unique("forbidden")
		_, _, err := c.Caller.CreateMachine(t.Context(), name, with(p))
		refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeEgressForbidden, "a rule of "+p.String())
		var e *machineapi.Error
		require.True(t, errors.As(err, &e))
		assert.Contains(t, e.Message, p.String(), "the refusal names the rule's prefix")
		assert.Contains(t, e.Message, f.String(), "the refusal names the forbidden prefix")
		_, err = c.Caller.Machine(t.Context(), name)
		refused(t, err, http.StatusNotFound, machineapi.CodeNotFound, "the refused create made no Machine")
	}
	create(t, c.Caller, unique("allowed"), with(outside))
}
