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
