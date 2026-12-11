package api

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/hostapi"
)

// lan is the forbidden prefixes of these tests: a host's LAN, IPv4 and IPv6.
var lan = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24"), netip.MustParsePrefix("fd12:3456:789a::/48")}

func startForbidding(t *testing.T, forbidden []netip.Prefix) *env {
	return startEnvRevoking(t, netip.MustParseAddr("10.1.0.1"), true, nil, func(d *Deps) { d.ForbiddenPrefixes = forbidden })
}

func egress(prefixes ...string) map[string]any {
	var rules []map[string]any
	for _, p := range prefixes {
		rules = append(rules, map[string]any{"prefix": p, "protocol": "tcp", "ports": []map[string]any{{"first": 443, "last": 443}}})
	}
	return map[string]any{"egress": rules}
}

func forbiddenBody(t *testing.T, b []byte) hostapi.ErrorBody {
	t.Helper()
	var e hostapi.ErrorBody
	require.NoError(t, json.Unmarshal(b, &e), string(b))
	return e
}

func TestCreate_ARuleOverlappingAForbiddenPrefixIsRefusedEgressForbidden(t *testing.T) {
	e := startForbidding(t, lan)
	c := e.as(t, ProvisionerOrganization)
	for _, p := range []string{"192.168.0.0/24", "192.168.0.1/32", "0.0.0.0/0", "fd12:3456:789a:1::/64", "::/0"} {
		for form, body := range map[string]map[string]any{"image": createBody(), "os": osBody()} {
			body["networkPolicy"] = egress("198.51.100.0/24", p)
			code, b := e.do(t, c, "POST", "/v1/microvms", body)
			require.Equal(t, 422, code, "%s form, a rule of %s: %s", form, p, b)
			got := forbiddenBody(t, b)
			assert.Equal(t, hostapi.CodeEgressForbidden, got.Code)
			assert.Equal(t, []string{"networkPolicy.egress[1]"}, got.Fields, "the rule at fault, not the one before it")
			assert.Contains(t, got.Error, p, "names the rule's prefix")
		}
	}
	assert.Empty(t, e.rt.machines, "no refused create made a microVM")
	assert.Empty(t, e.rt.pulled, "nor pulled its image")

	// The control: the same body with the rule outside every forbidden prefix is created.
	body := createBody()
	body["networkPolicy"] = egress("198.51.100.0/24", "192.168.1.0/24")
	code, b := e.do(t, c, "POST", "/v1/microvms", body)
	require.Equal(t, 201, code, string(b))
}

func TestCreate_AHostWithNoForbiddenPrefixRefusesNoRuleForIt(t *testing.T) {
	e := start(t)
	body := createBody()
	body["networkPolicy"] = egress("0.0.0.0/0")
	code, b := e.do(t, e.as(t, ProvisionerOrganization), "POST", "/v1/microvms", body)
	assert.Equal(t, 201, code, string(b))
}

func TestResume_ARuleOverlappingAForbiddenPrefixIsRefusedEgressForbidden(t *testing.T) {
	e := startForbidding(t, lan)
	c := e.as(t, ProvisionerOrganization)
	code, b := e.do(t, c, "POST", "/v1/microvms", createBody())
	require.Equal(t, 201, code, string(b))
	code, b = e.do(t, c, "POST", "/v1/microvms/web/snapshot", hostapi.SnapshotRequest{Name: "snap-1"})
	require.Equal(t, 201, code, string(b))

	rule := func(p string) hostapi.ResumeRequest {
		return hostapi.ResumeRequest{Name: "web2", NetworkPolicy: hostapi.Policy{Egress: []hostapi.Rule{{Prefix: p, Protocol: "any"}}}}
	}
	code, b = e.do(t, c, "POST", "/v1/snapshots/snap-1/resume", rule("192.168.0.0/16"))
	require.Equal(t, 422, code, string(b))
	got := forbiddenBody(t, b)
	assert.Equal(t, hostapi.CodeEgressForbidden, got.Code)
	assert.Equal(t, []string{"networkPolicy.egress[0]"}, got.Fields)
	assert.Contains(t, got.Error, "192.168.0.0/24", "names the forbidden prefix")
	assert.NotContains(t, e.rt.machines, "web2")

	code, b = e.do(t, c, "POST", "/v1/snapshots/snap-1/resume", rule("10.0.0.0/8"))
	require.Equal(t, 201, code, "the control: a rule outside every forbidden prefix: %s", b)
	assert.Contains(t, e.rt.machines, "web2")
}

func TestHost_ReportsTheForbiddenPrefixes(t *testing.T) {
	read := func(e *env) hostapi.Host {
		code, b := e.do(t, e.as(t, ReaderOrganization), "GET", "/v1/host", nil)
		require.Equal(t, 200, code, string(b))
		var h hostapi.Host
		require.NoError(t, json.Unmarshal(b, &h))
		return h
	}
	assert.Equal(t, []string{"192.168.0.0/24", "fd12:3456:789a::/48"}, read(startForbidding(t, lan)).ForbiddenPrefixes)
	assert.Nil(t, read(start(t)).ForbiddenPrefixes, "the control: a host that forbids none reports none")
}
