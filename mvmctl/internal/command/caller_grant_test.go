package command_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/orchapi"
)

func TestCallerGrant_ReplacesTheCallersAliasDomainsAndSaysWhatOrchKept(t *testing.T) {
	f := newFakeOrch(t)
	op := newOperator(t, f, "operator")

	out, err := run(t, op.args(f, "caller", "grant", "--name", "garam", "--alias-domain", "example.org", "--alias-domain", "example.com")...)
	require.NoError(t, err, out)
	assert.Contains(t, out, "the caller garam may publish aliases in example.org, example.com")
	out, err = run(t, op.args(f, "caller", "grant", "--name", "garam", "--no-alias-domains")...)
	require.NoError(t, err, out)
	assert.Contains(t, out, "the caller garam may publish aliases in no domain")

	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Equal(t, []orchapi.Caller{
		{Name: "garam", AliasDomains: []string{"example.org", "example.com"}},
		{Name: "garam", AliasDomains: []string{}},
	}, f.callers)
}

func TestCallerGrant_SendsNothingWithoutExactlyOneOfADomainAndNone(t *testing.T) {
	f := newFakeOrch(t)
	op := newOperator(t, f, "operator")

	for _, extra := range [][]string{
		{"--name", "garam"},
		{"--name", "garam", "--alias-domain", "example.com", "--no-alias-domains"},
		{"--name", "Not A Label", "--alias-domain", "example.com"},
		{"--alias-domain", "example.com"},
	} {
		_, err := run(t, op.args(f, append([]string{"caller", "grant"}, extra...)...)...)
		assert.Error(t, err, "%v", extra)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Empty(t, f.callers)
}
