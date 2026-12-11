package machineapitest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/machineapi"
)

// UnknownField checks that a create holding a field the version does not name, at the top of the
// spec or inside it, is 400 invalid and makes nothing, while the same spec without it creates.
func UnknownField(t *testing.T, c Config) {
	c = c.check(t)
	name := unique("field")
	t.Cleanup(func() { _ = c.Caller.DeleteMachine(context.Background(), name) })
	encoded, err := json.Marshal(c.Spec)
	require.NoError(t, err)
	spec := func() map[string]any {
		var m map[string]any
		require.NoError(t, json.Unmarshal(encoded, &m))
		return m
	}
	top, nested := spec(), spec()
	top["conformanceUnknown"] = true
	nested["volumes"].([]any)[0].(map[string]any)["conformanceUnknown"] = true
	for what, body := range map[string]map[string]any{"in the spec": top, "in a volume": nested} {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		status, answer := c.send(t, http.MethodPut, "machines/"+name, b)
		var refusal machineapi.ErrorBody
		require.NoError(t, json.Unmarshal(answer, &refusal), "%s: %s", what, answer)
		assert.Equal(t, http.StatusBadRequest, status, "an unknown field %s (%s)", what, refusal.Error)
		assert.Equal(t, machineapi.CodeInvalid, refusal.Code, "an unknown field %s", what)
		_, err = c.Caller.Machine(t.Context(), name)
		refused(t, err, http.StatusNotFound, machineapi.CodeNotFound, "the refused create made nothing")
	}
	status, answer := c.send(t, http.MethodPut, "machines/"+name, encoded)
	assert.Equal(t, http.StatusCreated, status, "the same spec without the field: %s", answer)
}

// NoHost checks that a running Machine's read names no host: no field of the Machine, its status
// or its address, as the server sends them, is named for one.
func NoHost(t *testing.T, c Config) {
	c = c.check(t)
	name := unique("nohost")
	create(t, c.Caller, name, c.Spec)
	waitPhase(t, c, c.Caller, name, machineapi.PhaseRunning)
	status, answer := c.send(t, http.MethodGet, "machines/"+name, nil)
	require.Equal(t, http.StatusOK, status, "%s", answer)
	var m struct {
		Status struct {
			Address map[string]any `json:"address"`
		} `json:"status"`
	}
	var whole, parts map[string]any
	require.NoError(t, json.Unmarshal(answer, &m))
	require.NoError(t, json.Unmarshal(answer, &whole))
	parts, _ = whole["status"].(map[string]any)
	require.NotEmpty(t, parts, "the answer has a status: %s", answer)
	require.NotEmpty(t, m.Status.Address, "the status has an address: %s", answer)
	for _, object := range []map[string]any{whole, parts, m.Status.Address} {
		for field := range object {
			assert.NotContains(t, strings.ToLower(field), "host", "a field of %s", answer)
		}
	}
}

// UnknownEnum checks that a create holding a value of an enumeration the version does not name is
// 422 invalid and makes nothing: a state, a service's protocol and proxy protocol, and an egress
// rule's protocol.
func UnknownEnum(t *testing.T, c Config) {
	c = c.check(t)
	const unknown = "conformance-unknown"
	for what, change := range map[string]func(*machineapi.Spec){
		"state":                func(s *machineapi.Spec) { s.State = unknown },
		"a service's protocol": func(s *machineapi.Spec) { s.Services[0].Protocol = unknown },
		"a proxy protocol":     func(s *machineapi.Spec) { s.Services[0].ProxyProtocol = unknown },
		"an egress rule's proto": func(s *machineapi.Spec) {
			s.NetworkPolicy.Egress = []machineapi.Rule{{Prefix: "192.0.2.0/24", Protocol: unknown}}
		},
	} {
		spec, name := c.Spec, unique("enum")
		spec.Services = slices.Clone(spec.Services)
		change(&spec)
		t.Cleanup(func() { _ = c.Caller.DeleteMachine(context.Background(), name) })
		_, _, err := c.Caller.CreateMachine(t.Context(), name, spec)
		refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeInvalid, "an unknown value of "+what)
		_, err = c.Caller.Machine(t.Context(), name)
		refused(t, err, http.StatusNotFound, machineapi.CodeNotFound, "the refused create made nothing")
	}
}

// UnknownPath checks that a path the API does not serve is 404 not-found to a caller.
func UnknownPath(t *testing.T, c Config) {
	c = c.check(t)
	status, answer := c.send(t, http.MethodGet, "conformance-unknown", nil)
	var refusal machineapi.ErrorBody
	require.NoError(t, json.Unmarshal(answer, &refusal), "%s", answer)
	assert.Equal(t, http.StatusNotFound, status, "%s", answer)
	assert.Equal(t, machineapi.CodeNotFound, refusal.Code)
}

// send sends body, when not nil, as the caller's JSON request of path, and returns the answer.
func (c Config) send(t *testing.T, method, path string, body []byte) (int, []byte) {
	t.Helper()
	require.NotNil(t, c.HTTP, "Config.HTTP")
	require.NotEmpty(t, c.URL, "Config.URL")
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, strings.TrimSuffix(c.URL, "/")+machineapi.PathPrefix+path, r)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, answer
}
