package machineapi_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/machineapi"
)

// A JSON decoder puts U+FFFD in place of a byte that is not UTF-8, and of an escaped lone
// surrogate, without an error, so a value is refused for the U+FFFD it reads as well as for a byte
// that is not UTF-8: the value stored is the value sent, or nothing.
func TestSecretRequestCheck_RefusesAValueThatIsNotUTF8(t *testing.T) {
	check := func(value string) error {
		return machineapi.SecretRequest{Value: value, Hosts: []string{"api.example.test"}}.Check()
	}
	require.NoError(t, check("tök€n-\U0001F511"), "control: a value of UTF-8 beyond ASCII")
	for what, body := range map[string]string{
		"a byte that is not UTF-8":  "{\"value\":\"t\xffk\"}",
		"an escaped lone surrogate": `{"value":"t\ud800k"}`,
		"an escaped U+FFFD":         `{"value":"t\ufffdk"}`,
	} {
		var r machineapi.SecretRequest
		require.NoError(t, json.Unmarshal([]byte(body), &r), "%s decodes without an error", what)
		r.Hosts = []string{"api.example.test"}
		err := r.Check()
		var field *machineapi.FieldError
		require.True(t, errors.As(err, &field), "%s: %v", what, err)
		assert.Equal(t, "value", field.Field, what)
		assert.Contains(t, err.Error(), "UTF-8", what)
	}
	assert.Error(t, check("t\xffk"), "a value that never passed a decoder")
}

func TestSecretRequestCheck_TakesPEMLineBreaksForAGitHubAppAndNoOtherProvider(t *testing.T) {
	app := &machineapi.GitHubApp{AppID: 1, InstallationID: 2}
	key := "-----BEGIN RSA PRIVATE KEY-----\r\nMIIE\n-----END RSA PRIVATE KEY-----\n"
	hosts := []string{"api.example.test"}
	require.NoError(t, machineapi.SecretRequest{Value: key, Hosts: hosts, Provider: machineapi.ProviderGitHubApp, GitHubApp: app}.Check())
	for _, p := range []string{"", machineapi.ProviderFixed} {
		assert.Error(t, machineapi.SecretRequest{Value: key, Hosts: hosts, Provider: p}.Check(), "control: a line break in a %q secret's value", p)
	}
	oauth := &machineapi.OAuthRefresh{TokenURL: "https://idp.example.test/token", ClientID: "c", ClientAuth: machineapi.ClientAuthNone}
	assert.Error(t, machineapi.SecretRequest{Value: key, Hosts: hosts, Provider: machineapi.ProviderOAuthRefresh, OAuthRefresh: oauth}.Check())
	assert.Error(t, machineapi.SecretRequest{Value: "k\x00", Hosts: hosts, Provider: machineapi.ProviderGitHubApp, GitHubApp: app}.Check())
}

func TestSecretRequestAnswer_RedactsTheValueAndTheClientSecretAndSharesNoMemory(t *testing.T) {
	r := machineapi.SecretRequest{Value: "v", Hosts: []string{"a.test"}, Provider: machineapi.ProviderOAuthRefresh,
		OAuthRefresh: &machineapi.OAuthRefresh{TokenURL: "https://idp.test/t", ClientID: "c", ClientAuth: machineapi.ClientAuthBasic, ClientSecret: "s3cret"}}
	a := r.Answer("n")
	assert.Equal(t, machineapi.Redacted, a.Value)
	assert.Equal(t, machineapi.Redacted, a.OAuthRefresh.ClientSecret)
	assert.Equal(t, "s3cret", r.OAuthRefresh.ClientSecret, "the request itself is not changed")
	a.Hosts[0] = "changed"
	assert.Equal(t, "a.test", r.Hosts[0])
	assert.Equal(t, machineapi.ProviderFixed, machineapi.SecretRequest{}.Answer("n").Provider, "a secret put without a provider is answered fixed")
}
