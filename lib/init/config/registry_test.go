package config_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/init/config"
	"github.com/garamsh/mvmd/lib/init/pkitest"
)

func TestParse_AcceptsRegistries(t *testing.T) {
	ca := pkitest.NewCA(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	doc := valid + "  registries:\n" +
		"    - host: r.example:5000\n      ca: |\n" + pkitest.Indent(ca.Cert, 8) +
		"      credential: {username: u, password: p}\n" +
		"    - host: helper.example\n      credential: {helper: example}\n"

	cfg, err := config.Parse([]byte(doc))

	require.NoError(t, err)
	require.Len(t, cfg.Spec.Registries, 2)
	assert.Equal(t, "p", cfg.Spec.Registries[0].Credential.Password)
	assert.Equal(t, "example", cfg.Spec.Registries[1].Credential.Helper)
	_, ok := cfg.Spec.Registry("r.example:5000")
	assert.True(t, ok)
}

func TestParse_RefusesARegistryAndNamesTheField(t *testing.T) {
	tests := []struct {
		name  string
		extra string
		field string
	}{
		{"both a helper and a password", "  registries:\n    - host: r.example\n      credential: {helper: example, username: u, password: p}\n", "spec.registries[0].credential"},
		{"a username with no password", "  registries:\n    - host: r.example\n      credential: {username: u}\n", "spec.registries[0].credential"},
		{"a bad host", "  registries:\n    - host: \"a/b\"\n", "spec.registries[0].host"},
		{"a host twice", "  registries:\n    - host: r.example\n    - host: r.example\n", "spec.registries[1].host"},
		{"a ca that is not PEM", "  registries:\n    - host: r.example\n      ca: nope\n", "spec.registries[0].ca"},
		{"a helper with a slash", "  registries:\n    - host: r.example\n      credential: {helper: ../x}\n", "spec.registries[0].credential.helper"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := config.Parse([]byte(valid + tt.extra))

			require.Error(t, err)
			assert.Contains(t, fields(t, err), tt.field)
		})
	}
}

// spec.aws, the IAM Roles Anywhere profile ADR 0100 removes, is refused as a field init does not
// know, named, rather than read and ignored.
func TestParse_RefusesSpecAWSAndNamesTheField(t *testing.T) {
	_, err := config.Parse([]byte(valid))
	require.NoError(t, err, "the control: the configuration without it is accepted")

	_, err = config.Parse([]byte(valid + "  aws:\n    region: eu-west-1\n"))

	require.Error(t, err)
	assert.Equal(t, []string{"spec.aws"}, fields(t, err))
}

func TestParse_ServiceWatchedFiles(t *testing.T) {
	tests := []struct {
		name, key, paths, field string
	}{
		{"a relative restartOnChange file", "restartOnChange", "[x.pem]", "spec.services[0].restartOnChange[0]"},
		{"an unclean logFiles file", "logFiles", "[/a, /b/../c]", "spec.services[0].logFiles[1]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := replaceFirst(valid, "      binary: /usr/bin/mvmd\n", "      binary: /usr/bin/mvmd\n      "+tt.key+": "+tt.paths+"\n")

			_, err := config.Parse([]byte(doc))

			require.Error(t, err)
			assert.Contains(t, fields(t, err), tt.field)
		})
	}
	cfg, err := config.Parse([]byte(replaceFirst(valid, "      binary: /usr/bin/mvmd\n", "      binary: /usr/bin/mvmd\n      restartOnChange: [/x.pem]\n      logFiles: [/l.log]\n")))
	require.NoError(t, err)
	assert.Equal(t, []string{"/x.pem"}, cfg.Spec.Services[0].RestartOnChange)
	assert.Equal(t, []string{"/l.log"}, cfg.Spec.Services[0].LogFiles)
	assert.False(t, cfg.Spec.Services[0].Equal(config.Service{Name: cfg.Spec.Services[0].Name, Binary: cfg.Spec.Services[0].Binary}))
}

func replaceFirst(s, from, to string) string {
	for i := 0; i+len(from) <= len(s); i++ {
		if s[i:i+len(from)] == from {
			return s[:i] + to + s[i+len(from):]
		}
	}
	panic("no " + from)
}
