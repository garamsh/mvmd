package api

import (
	"crypto/x509/pkix"
	"net/http"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/hostapi"
	"github.com/garamsh/mvmd/lib/identity"
)

// asUnits is a client whose certificate carries the given OrganizationalUnits and Organizations,
// as the signer's certificates carry a role in the OrganizationalUnit.
func (e *env) asUnits(t *testing.T, units, orgs []string) *http.Client {
	t.Helper()
	pair, _, _ := e.ca.issueSubject(t, pkix.Name{CommonName: "orch-1", OrganizationalUnit: units, Organization: orgs}, false)
	return e.client(pair)
}

func TestRoles_OrchsCertificateMayDoWhatOrchDoes(t *testing.T) {
	e := start(t)
	orch := e.asUnits(t, []string{string(identity.RoleOrch)}, nil)

	steps := []struct {
		method, path string
		body         any
		want         int
	}{
		{"GET", "/v1/host", nil, 200},
		{"POST", "/v1/microvms", createBody(), 201},
		{"POST", "/v1/microvms/web/stop", nil, 200},
		{"POST", "/v1/microvms/web/start", nil, 200},
		{"PUT", "/v1/networks/a", hostapi.NetworkRequest{Prefix: "10.1.0.0/16"}, 200},
		{"PUT", "/v1/peers", hostapi.PeersRequest{}, 200},
		{"GET", "/v1/tunnel", nil, 200},
		{"DELETE", "/v1/networks/a", nil, 204},
		{"DELETE", "/v1/microvms/web", nil, 204},
	}
	for _, s := range steps {
		code, b := e.do(t, orch, s.method, s.path, s.body)
		assert.Equal(t, s.want, code, "%s %s: %s", s.method, s.path, b)
	}
}

func TestRoles_OnlyTheOrchUnitGrantsTheOrchRole(t *testing.T) {
	e := start(t)
	// The control: orch's role writes.
	code, _ := e.do(t, e.asUnits(t, []string{string(identity.RoleOrch)}, nil), "POST", "/v1/microvms", createBody())
	require.Equal(t, 201, code)

	for name, units := range map[string][]string{
		"host":         {string(identity.RoleHost)},
		"orch and one": {string(identity.RoleOrch), string(identity.RoleOperator)},
		"unknown":      {"naru:host-provisioner"},
	} {
		c := e.asUnits(t, units, nil)
		code, _ := e.do(t, c, "GET", "/v1/host", nil)
		assert.Equal(t, 403, code, "%s may not read", name)
		code, _ = e.do(t, c, "DELETE", "/v1/microvms/web", nil)
		assert.Equal(t, 403, code, "%s may not write", name)
	}
	assert.Len(t, e.rt.machines, 1, "a refused request reached mvmd")
}

func TestRoles_OrchsUnitDoesNotRaiseAReader(t *testing.T) {
	e := start(t)
	// A reader's Organization with no unit still reads and does not write.
	reader := e.asUnits(t, nil, []string{ReaderOrganization})
	code, _ := e.do(t, reader, "GET", "/v1/host", nil)
	assert.Equal(t, 200, code)
	code, _ = e.do(t, reader, "POST", "/v1/microvms", createBody())
	assert.Equal(t, 403, code)
}

// The signer issues roles to people and tools under the operator authority, which a seed-joined host
// trusts: the host API takes their role from the certificate's unit (naru ADR 0080).
func TestRoles_ThePeopleAndToolsRolesTheSignerIssuesAreTheHostsRoles(t *testing.T) {
	e := start(t)
	tests := []struct {
		unit             identity.Role
		read, write, del int
	}{
		{identity.RoleRoot, 200, 201, 204},
		{identity.RoleOperator, 200, 201, 204},
		{identity.RoleReader, 200, 403, 403},
		{identity.RoleAutomation, 200, 403, 403},
		{identity.RoleHost, 403, 403, 403},
	}
	for _, tc := range tests {
		c := e.asUnits(t, []string{string(tc.unit)}, nil)
		name := "vm-" + string(tc.unit)
		code, b := e.do(t, c, "GET", "/v1/host", nil)
		assert.Equal(t, tc.read, code, "%s reads: %s", tc.unit, b)
		body := createBody()
		body["name"] = name
		code, b = e.do(t, c, "POST", "/v1/microvms", body)
		assert.Equal(t, tc.write, code, "%s creates: %s", tc.unit, b)
		code, _ = e.do(t, c, "DELETE", "/v1/microvms/"+name, nil)
		assert.Equal(t, tc.del, code, "%s deletes", tc.unit)
	}
}

func TestRoles_ASingleHostRefusesOrchAndServesItsOperator(t *testing.T) {
	e := startEnvRevoking(t, netip.MustParseAddr("10.1.0.1"), true, nil, func(d *Deps) { d.SingleHost = true })
	orch := e.asUnits(t, []string{string(identity.RoleOrch)}, nil)
	for _, s := range []struct{ method, path string }{{"GET", "/v1/host"}, {"POST", "/v1/microvms"}} {
		code, b := e.do(t, orch, s.method, s.path, createBody())
		assert.Equal(t, http.StatusForbidden, code, "%s %s: %s", s.method, s.path, b)
	}
	assert.Empty(t, e.rt.machines, "a refused request reached mvmd")
	code, _ := e.do(t, e.asUnits(t, []string{string(identity.RoleOperator)}, nil), "POST", "/v1/microvms", createBody())
	assert.Equal(t, http.StatusCreated, code, "control: the operator writes")
}
