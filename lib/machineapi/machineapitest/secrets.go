package machineapitest

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/machineapi"
)

// SecretMarker begins every secret value GatewaySecrets writes, so an implementation's own test can
// assert that its logs, which no scenario reads, never hold one.
const SecretMarker = "conformance-secret-value-"

// GatewaySecrets checks the egress gateway's secrets (spec release 4): a secret is its caller's
// own, a PUT creates or replaces it, and no answer, refusal or read of anything of the caller's
// holds its value; a Machine's spec keeps the gateway hosts and placeholder bindings it is given,
// binds only secrets its caller has, and keeps its bindings when a secret goes.
func GatewaySecrets(t *testing.T, c Config) {
	c = c.check(t)
	ctx := t.Context()
	value, changed := unique(SecretMarker+"a"), unique(SecretMarker+"b")
	name, second, only := unique("secret"), unique("secret"), unique("secret-only")
	for _, cl := range []*machineapi.Client{c.Caller, c.Other} {
		t.Cleanup(func() {
			for _, n := range []string{name, second, only} {
				_ = cl.DeleteSecret(context.Background(), n)
			}
		})
	}
	hosts := []string{"api.conformance.example", "*.conformance.example:8443"}
	// leaks fails the test where an answer of the server holds a value the scenario wrote.
	leaks := func(answer []byte, what string) {
		t.Helper()
		for _, v := range []string{value, changed} {
			assert.NotContains(t, string(answer), v, "%s holds a secret's value", what)
		}
	}

	s, created, err := c.Caller.PutSecret(ctx, name, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)
	assert.True(t, created, "a new secret answers 201")
	assert.Equal(t, machineapi.Secret{Name: name, Hosts: hosts, Value: machineapi.Redacted}, s)
	_, created, err = c.Caller.PutSecret(ctx, name, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)
	assert.False(t, created, "the same secret again answers 200")
	s, created, err = c.Caller.PutSecret(ctx, name, machineapi.SecretRequest{Value: changed, Hosts: hosts[:1]})
	require.NoError(t, err, "another value and hosts replace the secret's")
	assert.False(t, created)
	assert.Equal(t, machineapi.Secret{Name: name, Hosts: hosts[:1], Value: machineapi.Redacted}, s)
	_, _, err = c.Caller.PutSecret(ctx, second, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)
	_, _, err = c.Caller.PutSecret(ctx, only, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)

	got, err := c.Caller.Secret(ctx, name)
	require.NoError(t, err)
	assert.Equal(t, machineapi.Secret{Name: name, Hosts: hosts[:1], Value: machineapi.Redacted}, got, "a read answers the hosts and never the value")
	list, err := c.Caller.Secrets(ctx)
	require.NoError(t, err)
	var mine []machineapi.Secret
	for _, x := range list {
		if x.Name == name || x.Name == second || x.Name == only {
			mine = append(mine, x)
		}
	}
	want := []machineapi.Secret{got, {Name: second, Hosts: hosts, Value: machineapi.Redacted}, {Name: only, Hosts: hosts, Value: machineapi.Redacted}}
	slices.SortFunc(want, func(a, b machineapi.Secret) int { return strings.Compare(a.Name, b.Name) })
	assert.Equal(t, want, mine, "the list answers each secret without its value, ordered by name")
	assert.True(t, slices.IsSortedFunc(list, func(a, b machineapi.Secret) int { return strings.Compare(a.Name, b.Name) }), "the list is ordered by name")

	for what, r := range map[string]machineapi.SecretRequest{
		"an empty value":             {Value: "", Hosts: hosts},
		"a value with a line feed":   {Value: value + "\n", Hosts: hosts},
		"a value with a NUL":         {Value: value + "\x00", Hosts: hosts},
		"a value that is not UTF-8":  {Value: value + "\xff", Hosts: hosts},
		"a value above 8192 bytes":   {Value: value + strings.Repeat("x", machineapi.MaxSecretBytes), Hosts: hosts},
		"no host":                    {Value: value},
		"an address for a host":      {Value: value, Hosts: []string{"192.0.2.1"}},
		"an upper-case host":         {Value: value, Hosts: []string{"API.conformance.example"}},
		"a bare wildcard":            {Value: value, Hosts: []string{"*"}},
		"port 0":                     {Value: value, Hosts: []string{"api.conformance.example:0"}},
		"a port with a leading zero": {Value: value, Hosts: []string{"api.conformance.example:0443"}},
		"a host named twice":         {Value: value, Hosts: []string{hosts[0], hosts[0]}},
	} {
		_, _, err = c.Caller.PutSecret(ctx, name, r)
		refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeInvalid, what)
		leaks([]byte(err.Error()), "the refusal of "+what)
	}
	_, _, err = c.Caller.PutSecret(ctx, "Not_A_Label", machineapi.SecretRequest{Value: value, Hosts: hosts})
	refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeInvalid, "a name that is not a DNS label")
	for what, body := range map[string]string{
		"an unknown field":            `{"value":"` + value + `","hosts":["api.conformance.example"],"conformanceUnknown":1}`,
		"a value that is not quoted":  `{"value":` + value + `,"hosts":["api.conformance.example"]}`,
		"a raw control in the string": `{"value":"` + value + "\x01" + `","hosts":["api.conformance.example"]}`,
		"a number for the hosts":      `{"value":"` + value + `","hosts":1}`,
		"the value as a field's name": `{"` + value + `":"","hosts":["api.conformance.example"]}`,
	} {
		status, answer := c.send(t, http.MethodPut, "secrets/"+name, []byte(body))
		var refusal machineapi.ErrorBody
		require.NoError(t, json.Unmarshal(answer, &refusal), "%s: %s", what, answer)
		assert.Equal(t, http.StatusBadRequest, status, "%s (%s)", what, refusal.Error)
		assert.Equal(t, machineapi.CodeInvalid, refusal.Code, what)
		leaks(answer, "the refusal of "+what)
	}
	// A JSON decoder reads each of these as U+FFFD, without an error; the value is refused rather
	// than stored changed. The control is a value of UTF-8 beyond ASCII, which is taken.
	_, _, err = c.Caller.PutSecret(ctx, name, machineapi.SecretRequest{Value: changed + "-tök€n", Hosts: hosts[:1]})
	require.NoError(t, err, "control: a value of UTF-8 beyond ASCII")
	for what, body := range map[string]string{
		"a byte that is not UTF-8":  `{"value":"` + value + "\xff" + `","hosts":["api.conformance.example"]}`,
		"an escaped lone surrogate": `{"value":"` + value + `\ud800","hosts":["api.conformance.example"]}`,
		"an escaped U+FFFD":         `{"value":"` + value + `\ufffd","hosts":["api.conformance.example"]}`,
	} {
		status, answer := c.send(t, http.MethodPut, "secrets/"+name, []byte(body))
		var refusal machineapi.ErrorBody
		require.NoError(t, json.Unmarshal(answer, &refusal), "%s: %s", what, answer)
		assert.Equal(t, http.StatusUnprocessableEntity, status, "%s (%s)", what, refusal.Error)
		assert.Equal(t, machineapi.CodeInvalid, refusal.Code, what)
		leaks(answer, "the refusal of "+what)
	}
	got, err = c.Caller.Secret(ctx, name)
	require.NoError(t, err)
	assert.Equal(t, hosts[:1], got.Hosts, "no refused PUT changed the secret")

	_, err = c.Other.Secret(ctx, name)
	refused(t, err, http.StatusNotFound, machineapi.CodeNotFound, "another caller's secret read")
	refused(t, c.Other.DeleteSecret(ctx, name), http.StatusNotFound, machineapi.CodeNotFound, "another caller's secret delete")
	theirs, err := c.Other.Secrets(ctx)
	require.NoError(t, err)
	assert.False(t, slices.ContainsFunc(theirs, func(x machineapi.Secret) bool { return x.Name == name }), "another caller's list holds no secret of the caller's")
	_, created, err = c.Other.PutSecret(ctx, name, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)
	assert.True(t, created, "the same name under another caller is another secret")
	got, err = c.Caller.Secret(ctx, name)
	require.NoError(t, err)
	assert.Equal(t, hosts[:1], got.Hosts, "and leaves the caller's as it was")

	spec := c.Spec
	spec.GatewayHosts = []string{"api.conformance.example", "*.conformance.example:8443", "plain.conformance.example"}
	spec.SecretBindings = []machineapi.SecretBinding{{Placeholder: "CONFORMANCE_TOKEN", Secret: name}, {Placeholder: "{{only}}", Secret: only}}
	machine := unique("gateway")
	m := create(t, c.Caller, machine, spec)
	read, err := c.Caller.Machine(ctx, machine)
	require.NoError(t, err)
	for what, x := range map[string]machineapi.Spec{"create": m.Spec, "read": read.Spec} {
		assert.Equal(t, spec.GatewayHosts, x.GatewayHosts, "%s keeps the gateway hosts", what)
		assert.Equal(t, spec.SecretBindings, x.SecretBindings, "%s keeps the bindings, placeholders and names", what)
	}
	_, created, err = c.Caller.CreateMachine(ctx, machine, spec)
	require.NoError(t, err)
	assert.False(t, created, "the same bindings again are the same spec")
	other := spec
	other.SecretBindings = []machineapi.SecretBinding{{Placeholder: "CONFORMANCE_TOKEN", Secret: second}}
	_, _, err = c.Caller.CreateMachine(ctx, machine, other)
	refused(t, err, http.StatusConflict, machineapi.CodeConflict, "other bindings under the same name")

	absent := spec
	absent.SecretBindings = []machineapi.SecretBinding{{Placeholder: "CONFORMANCE_TOKEN", Secret: unique("absent")}}
	theirName := unique("gateway-theirs")
	t.Cleanup(func() { _ = c.Other.DeleteMachine(context.Background(), theirName) })
	_, _, err = c.Caller.CreateMachine(ctx, unique("gateway-absent"), absent)
	refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeSecretNotFound, "a binding of a secret the caller has not")
	onlyMine := spec
	onlyMine.SecretBindings = []machineapi.SecretBinding{{Placeholder: "{{only}}", Secret: only}}
	_, _, err = c.Other.CreateMachine(ctx, theirName, onlyMine)
	refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeSecretNotFound, "a binding of another caller's secret")
	_, err = c.Other.Machine(ctx, theirName)
	refused(t, err, http.StatusNotFound, machineapi.CodeNotFound, "the refused create made nothing")
	sharedName := spec
	sharedName.SecretBindings = []machineapi.SecretBinding{{Placeholder: "CONFORMANCE_TOKEN", Secret: name}}
	_, created, err = c.Other.CreateMachine(ctx, theirName, sharedName)
	require.NoError(t, err, "the other caller binds its own secret of the same name")
	assert.True(t, created)

	for what, change := range map[string]func(*machineapi.Spec){
		"an address for a gateway host": func(s *machineapi.Spec) { s.GatewayHosts = []string{"192.0.2.1"} },
		"a gateway host named twice":    func(s *machineapi.Spec) { s.GatewayHosts = []string{"a.conformance.example", "a.conformance.example"} },
		"an empty placeholder": func(s *machineapi.Spec) {
			s.SecretBindings = []machineapi.SecretBinding{{Placeholder: "", Secret: name}}
		},
		"a placeholder with a space": func(s *machineapi.Spec) {
			s.SecretBindings = []machineapi.SecretBinding{{Placeholder: "A B", Secret: name}}
		},
		"a placeholder twice": func(s *machineapi.Spec) {
			s.SecretBindings = []machineapi.SecretBinding{{Placeholder: "TOKEN", Secret: name}, {Placeholder: "TOKEN", Secret: second}}
		},
		"a placeholder inside another": func(s *machineapi.Spec) {
			s.SecretBindings = []machineapi.SecretBinding{{Placeholder: "TOKEN", Secret: name}, {Placeholder: "MY_TOKEN_2", Secret: second}}
		},
		"a secret name that is not a DNS label": func(s *machineapi.Spec) {
			s.SecretBindings = []machineapi.SecretBinding{{Placeholder: "TOKEN", Secret: "Not_A_Label"}}
		},
	} {
		bad, n := spec, unique("gateway-bad")
		change(&bad)
		t.Cleanup(func() { _ = c.Caller.DeleteMachine(context.Background(), n) })
		_, _, err = c.Caller.CreateMachine(ctx, n, bad)
		refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeInvalid, what)
	}

	require.NoError(t, c.Caller.DeleteSecret(ctx, only), "a secret a Machine binds can be deleted")
	_, err = c.Caller.Secret(ctx, only)
	refused(t, err, http.StatusNotFound, machineapi.CodeNotFound, "a deleted secret")
	refused(t, c.Caller.DeleteSecret(ctx, only), http.StatusNotFound, machineapi.CodeNotFound, "a deleted secret's delete")
	read, err = c.Caller.Machine(ctx, machine)
	require.NoError(t, err)
	assert.Equal(t, spec.SecretBindings, read.Spec.SecretBindings, "the Machine keeps its bindings")
	_, created, err = c.Caller.PutSecret(ctx, only, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)
	assert.True(t, created, "the name is free again")

	for _, path := range []string{"secrets/" + name, "secrets", "machines/" + machine, "machines", "events"} {
		status, answer := c.send(t, http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, status, "GET %s: %s", path, answer)
		leaks(answer, "GET "+path)
	}
}
