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

// fixedSecret is the answer for a secret put with a value and hosts alone.
func fixedSecret(name string, hosts []string) machineapi.Secret {
	return machineapi.Secret{Name: name, Hosts: hosts, Value: machineapi.Redacted, Provider: machineapi.ProviderFixed}
}

// GatewaySecrets checks the egress gateway's secrets (spec release 4, and release 6's opt-ins and providers): a secret is its caller's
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
	clientSecret := SecretMarker + "client-secret"
	pem := SecretMarker + "pem-line"
	app, oauth := unique("secret-app"), unique("secret-oauth")
	t.Cleanup(func() {
		for _, n := range []string{app, oauth} {
			_ = c.Caller.DeleteSecret(context.Background(), n)
		}
	})
	// leaks fails the test where an answer of the server holds a value the scenario wrote.
	leaks := func(answer []byte, what string) {
		t.Helper()
		for _, v := range []string{value, changed, clientSecret, pem} {
			assert.NotContains(t, string(answer), v, "%s holds a secret's value", what)
		}
	}

	s, created, err := c.Caller.PutSecret(ctx, name, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)
	assert.True(t, created, "a new secret answers 201")
	assert.Equal(t, fixedSecret(name, hosts), s)
	_, created, err = c.Caller.PutSecret(ctx, name, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)
	assert.False(t, created, "the same secret again answers 200")
	s, created, err = c.Caller.PutSecret(ctx, name, machineapi.SecretRequest{Value: changed, Hosts: hosts[:1]})
	require.NoError(t, err, "another value and hosts replace the secret's")
	assert.False(t, created)
	assert.Equal(t, fixedSecret(name, hosts[:1]), s)
	_, _, err = c.Caller.PutSecret(ctx, second, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)
	_, _, err = c.Caller.PutSecret(ctx, only, machineapi.SecretRequest{Value: value, Hosts: hosts})
	require.NoError(t, err)

	got, err := c.Caller.Secret(ctx, name)
	require.NoError(t, err)
	assert.Equal(t, fixedSecret(name, hosts[:1]), got, "a read answers the hosts and never the value")
	list, err := c.Caller.Secrets(ctx)
	require.NoError(t, err)
	var mine []machineapi.Secret
	for _, x := range list {
		if x.Name == name || x.Name == second || x.Name == only {
			mine = append(mine, x)
		}
	}
	want := []machineapi.Secret{got, fixedSecret(second, hosts), fixedSecret(only, hosts)}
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

	// Release 6: the opt-ins and the providers are kept and read back, and what is secret is not.
	opted := machineapi.SecretRequest{Value: value, Hosts: hosts, Body: true, Query: true}
	s, _, err = c.Caller.PutSecret(ctx, second, opted)
	require.NoError(t, err)
	assert.Equal(t, machineapi.Secret{Name: second, Hosts: hosts, Value: machineapi.Redacted, Body: true, Query: true, Provider: machineapi.ProviderFixed}, s, "the opt-ins are kept")
	s, _, err = c.Caller.PutSecret(ctx, second, machineapi.SecretRequest{Value: value, Hosts: hosts, Provider: machineapi.ProviderFixed})
	require.NoError(t, err)
	assert.Equal(t, fixedSecret(second, hosts), s, "a PUT replaces the opt-ins: absent they are off")
	key := "-----BEGIN RSA PRIVATE KEY-----\n" + pem + "\n-----END RSA PRIVATE KEY-----\n"
	github := machineapi.SecretRequest{Value: key, Hosts: hosts, Provider: machineapi.ProviderGitHubApp,
		GitHubApp: &machineapi.GitHubApp{AppID: 42, InstallationID: 77, API: "https://ghe.conformance.example/api/v3"}}
	s, created, err = c.Caller.PutSecret(ctx, app, github)
	require.NoError(t, err, "a GitHub App's key is PEM, whose line breaks the value takes")
	assert.True(t, created)
	assert.Equal(t, machineapi.Secret{Name: app, Hosts: hosts, Value: machineapi.Redacted, Provider: machineapi.ProviderGitHubApp, GitHubApp: github.GitHubApp}, s)
	oauthReq := machineapi.SecretRequest{Value: value, Hosts: hosts, Query: true, Provider: machineapi.ProviderOAuthRefresh,
		OAuthRefresh: &machineapi.OAuthRefresh{TokenURL: "https://idp.conformance.example/token", ClientID: "client", ClientAuth: machineapi.ClientAuthPost, ClientSecret: clientSecret, Scope: "read write"}}
	s, _, err = c.Caller.PutSecret(ctx, oauth, oauthReq)
	require.NoError(t, err)
	wantOAuth := *oauthReq.OAuthRefresh
	wantOAuth.ClientSecret = machineapi.Redacted
	assert.Equal(t, machineapi.Secret{Name: oauth, Hosts: hosts, Value: machineapi.Redacted, Query: true, Provider: machineapi.ProviderOAuthRefresh, OAuthRefresh: &wantOAuth}, s, "the client secret is answered <set>")
	got, err = c.Caller.Secret(ctx, oauth)
	require.NoError(t, err)
	assert.Equal(t, s, got, "a read answers what the PUT did")
	public := oauthReq
	public.OAuthRefresh = &machineapi.OAuthRefresh{TokenURL: "https://idp.conformance.example/token", ClientID: "client", ClientAuth: machineapi.ClientAuthNone}
	s, _, err = c.Caller.PutSecret(ctx, oauth, public)
	require.NoError(t, err, "a public client has no secret")
	assert.Equal(t, public.OAuthRefresh, s.OAuthRefresh)
	for what, r := range map[string]machineapi.SecretRequest{
		"a provider that is unknown":           {Value: value, Hosts: hosts, Provider: "vault"},
		"a fixed secret that names an App":     {Value: value, Hosts: hosts, GitHubApp: github.GitHubApp},
		"a fixed secret that names a client":   {Value: value, Hosts: hosts, OAuthRefresh: oauthReq.OAuthRefresh},
		"a githubApp that names no App":        {Value: key, Hosts: hosts, Provider: machineapi.ProviderGitHubApp},
		"a githubApp that names a client":      {Value: key, Hosts: hosts, Provider: machineapi.ProviderGitHubApp, GitHubApp: github.GitHubApp, OAuthRefresh: oauthReq.OAuthRefresh},
		"a githubApp with no App id":           {Value: key, Hosts: hosts, Provider: machineapi.ProviderGitHubApp, GitHubApp: &machineapi.GitHubApp{InstallationID: 1}},
		"a githubApp whose api is http":        {Value: key, Hosts: hosts, Provider: machineapi.ProviderGitHubApp, GitHubApp: &machineapi.GitHubApp{AppID: 1, InstallationID: 1, API: "http://api.conformance.example"}},
		"an oauthRefresh that names no client": {Value: value, Hosts: hosts, Provider: machineapi.ProviderOAuthRefresh},
		"an oauthRefresh whose endpoint is http": {Value: value, Hosts: hosts, Provider: machineapi.ProviderOAuthRefresh,
			OAuthRefresh: &machineapi.OAuthRefresh{TokenURL: "http://idp.conformance.example/token", ClientID: "c", ClientAuth: machineapi.ClientAuthNone}},
		"an oauthRefresh with no clientAuth": {Value: value, Hosts: hosts, Provider: machineapi.ProviderOAuthRefresh,
			OAuthRefresh: &machineapi.OAuthRefresh{TokenURL: "https://idp.conformance.example/token", ClientID: "c"}},
		"an oauthRefresh by secret with none": {Value: value, Hosts: hosts, Provider: machineapi.ProviderOAuthRefresh,
			OAuthRefresh: &machineapi.OAuthRefresh{TokenURL: "https://idp.conformance.example/token", ClientID: "c", ClientAuth: machineapi.ClientAuthBasic}},
		"a public oauthRefresh with a secret": {Value: value, Hosts: hosts, Provider: machineapi.ProviderOAuthRefresh,
			OAuthRefresh: &machineapi.OAuthRefresh{TokenURL: "https://idp.conformance.example/token", ClientID: "c", ClientAuth: machineapi.ClientAuthNone, ClientSecret: clientSecret}},
		"a line break in an oauthRefresh's refresh token": {Value: value + "\n", Hosts: hosts, Provider: machineapi.ProviderOAuthRefresh, OAuthRefresh: oauthReq.OAuthRefresh},
		"a NUL in a githubApp's key":                      {Value: key + "\x00", Hosts: hosts, Provider: machineapi.ProviderGitHubApp, GitHubApp: github.GitHubApp},
	} {
		_, _, err = c.Caller.PutSecret(ctx, app, r)
		refused(t, err, http.StatusUnprocessableEntity, machineapi.CodeInvalid, what)
		leaks([]byte(err.Error()), "the refusal of "+what)
	}
	got, err = c.Caller.Secret(ctx, app)
	require.NoError(t, err)
	assert.Equal(t, machineapi.Secret{Name: app, Hosts: hosts, Value: machineapi.Redacted, Provider: machineapi.ProviderGitHubApp, GitHubApp: github.GitHubApp}, got, "no refused PUT changed the secret")

	for _, path := range []string{"secrets/" + name, "secrets/" + app, "secrets/" + oauth, "secrets", "machines/" + machine, "machines", "events"} {
		status, answer := c.send(t, http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, status, "GET %s: %s", path, answer)
		leaks(answer, "GET "+path)
	}
}
