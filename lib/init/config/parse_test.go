package config_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/init/config"
)

const valid = `apiVersion: naru.garam.sh/v1alpha1
kind: NodeConfig
metadata:
  name: node-1
spec:
  services:
    - name: mvmd
      binary: /usr/bin/mvmd
      args: ["--state-dir", "/var/lib/mvmd"]
      env:
        MVMD_LOG: debug
    - name: etcd
      binary: /usr/bin/etcd
  dataDisk:
    label: NARUDATA
    mountPoint: /var/lib/mvmd
  network:
    forwarding: [ipv4, ipv6]
  files:
    - path: /run/mvmd/config.json
      mode: "0600"
      content: |
        {"listen": ":8080"}
    - path: /run/mvmd/token
      content: secret
`

// fields returns the Field of every *FieldError joined in err.
func fields(t *testing.T, err error) []string {
	t.Helper()
	var out []string
	var walk func(error)
	walk = func(e error) {
		var fe *config.FieldError
		if j, ok := e.(interface{ Unwrap() []error }); ok {
			for _, c := range j.Unwrap() {
				walk(c)
			}
		} else if errors.As(e, &fe) {
			out = append(out, fe.Field)
		}
	}
	walk(err)
	return out
}

func TestParse_Valid(t *testing.T) {
	cfg, err := config.Parse([]byte(valid))
	require.NoError(t, err)

	assert.Equal(t, "node-1", cfg.Metadata.Name)
	require.Len(t, cfg.Spec.Services, 2)
	assert.Equal(t, "mvmd", cfg.Spec.Services[0].Name)
	assert.Equal(t, []string{"--state-dir", "/var/lib/mvmd"}, cfg.Spec.Services[0].Args)
	assert.Equal(t, map[string]string{"MVMD_LOG": "debug"}, cfg.Spec.Services[0].Env)
	assert.Equal(t, "NARUDATA", cfg.Spec.DataDisk.Label)
	assert.Equal(t, []config.Family{config.IPv4, config.IPv6}, cfg.Spec.Network.Forwarding)
	require.Len(t, cfg.Spec.Files, 2)
	assert.Equal(t, "/run/mvmd/config.json", cfg.Spec.Files[0].Path)
	assert.Equal(t, "{\"listen\": \":8080\"}\n", cfg.Spec.Files[0].Content)
	assert.Equal(t, os.FileMode(0o600), cfg.Spec.Files[0].Perm())
	assert.Equal(t, os.FileMode(0o644), cfg.Spec.Files[1].Perm(), "a file without a mode is 0644")
}

// A host's layout wrote spec.controlPlane: false, and controlPlane: false on each service, before
// naru ran no control plane (naru ADR 0114), so a stored configuration with them still boots; true is
// refused.
func TestParse_ARetiredControlPlaneOfFalseIsReadAsNoFieldAndTrueIsRefused(t *testing.T) {
	without, err := config.Parse([]byte(valid))
	require.NoError(t, err)
	with, err := config.Parse([]byte(replaceFirst(replaceFirst(valid, "spec:\n", "spec:\n  controlPlane: false\n"),
		"      binary: /usr/bin/etcd\n", "      binary: /usr/bin/etcd\n      controlPlane: false\n")))
	require.NoError(t, err)
	assert.Equal(t, without, with)

	_, err = config.Parse([]byte(replaceFirst(valid, "spec:\n", "spec:\n  controlPlane: true\n")))
	assert.Equal(t, []string{"spec.controlPlane"}, fields(t, err))
	_, err = config.Parse([]byte(replaceFirst(valid, "      binary: /usr/bin/etcd\n", "      binary: /usr/bin/etcd\n      controlPlane: true\n")))
	assert.Equal(t, []string{"spec.services[1].controlPlane"}, fields(t, err))
}

// A host's layout wrote spec.pki with two empty lists before init issued no certificate
// (naru ADR 0115), so a stored configuration with them still boots; an entry is refused.
func TestParse_ARetiredPKIWithEmptyListsIsReadAsNoFieldAndAnEntryIsRefused(t *testing.T) {
	without, err := config.Parse([]byte(valid))
	require.NoError(t, err)
	with, err := config.Parse([]byte(replaceFirst(valid, "spec:\n", "spec:\n  pki:\n    authorities: []\n    certificates: []\n")))
	require.NoError(t, err)
	assert.Equal(t, without, with)

	for _, list := range []string{"authorities", "certificates"} {
		_, err = config.Parse([]byte(replaceFirst(valid, "spec:\n", "spec:\n  pki:\n    "+list+":\n      - name: ca\n")))
		assert.Equal(t, []string{"spec.pki"}, fields(t, err), list)
	}
}

func TestParse_RefusesAndNamesTheField(t *testing.T) {
	tests := []struct {
		name  string
		from  string
		to    string
		field string
	}{
		{"unknown apiVersion", "naru.garam.sh/v1alpha1", "naru.garam.sh/v2", "apiVersion"},
		{"unknown kind", "kind: NodeConfig", "kind: Other", "kind"},
		{"empty node name", "name: node-1", "name: ''", "metadata.name"},
		{"unknown top-level field", "spec:\n", "bogus: 1\nspec:\n", "bogus"},
		{"unknown nested field", "      binary: /usr/bin/mvmd\n", "      binary: /usr/bin/mvmd\n      bogus: 1\n", "spec.services[0].bogus"},
		{"mistyped bool", "    label: NARUDATA\n", "    label: NARUDATA\n    formatBlank: maybe\n", "spec.dataDisk.formatBlank"},
		{"relative binary", "binary: /usr/bin/etcd", "binary: etcd", "spec.services[1].binary"},
		{"duplicate service name", "name: etcd", "name: mvmd", "spec.services[1].name"},
		{"reserved service name", "name: etcd", "name: detached", "spec.services[1].name"},
		{"invalid env name", "MVMD_LOG: debug", "'A=B': debug", "spec.services[0].env"},
		{"disk named twice", "label: NARUDATA", "label: NARUDATA\n    device: /dev/vdb", "spec.dataDisk"},
		{"disk not named", "    label: NARUDATA\n", "", "spec.dataDisk"},
		{"format blank without a label", "label: NARUDATA", "device: /dev/vdb\n    formatBlank: true", "spec.dataDisk.formatBlank"},
		{"label too long", "NARUDATA", "ABCDEFGHIJKLMNOPQ", "spec.dataDisk.label"},
		{"relative mount point", "mountPoint: /var/lib/mvmd", "mountPoint: var/lib", "spec.dataDisk.mountPoint"},
		{"unknown family", "[ipv4, ipv6]", "[ipv4, ipx]", "spec.network.forwarding[1]"},
		{"repeated family", "[ipv4, ipv6]", "[ipv4, ipv4]", "spec.network.forwarding[1]"},
		{"file outside /run", "path: /run/mvmd/token", "path: /etc/token", "spec.files[1].path"},
		{"file path not clean", "path: /run/mvmd/token", "path: /run/mvmd/../token", "spec.files[1].path"},
		{"file in init's directory", "path: /run/mvmd/token", "path: /run/naru/resolv.conf", "spec.files[1].path"},
		{"file that is init's directory", "path: /run/mvmd/token", "path: /run/naru", "spec.files[1].path"},
		{"file mode not octal", `mode: "0600"`, `mode: "rw"`, "spec.files[0].mode"},
		{"file mode with a setuid bit", `mode: "0600"`, `mode: "4755"`, "spec.files[0].mode"},
		{"file path used twice", "path: /run/mvmd/token", "path: /run/mvmd/config.json", "spec.files[1].path"},
		{"file path inside another file", "path: /run/mvmd/token", "path: /run/mvmd/config.json/x", "spec.files[1].path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Contains(t, valid, tt.from, "the case must change the valid document")
			doc := strings.Replace(valid, tt.from, tt.to, 1)

			_, err := config.Parse([]byte(doc))

			require.Error(t, err)
			assert.Contains(t, fields(t, err), tt.field)
			assert.Contains(t, err.Error(), tt.field)
		})
	}
}

func TestParse_RefusesUnparsableFile(t *testing.T) {
	_, err := config.Parse([]byte("spec: ["))

	require.Error(t, err)
	assert.Empty(t, fields(t, err), "a syntax error concerns no field")
}

func TestParse_ReportsEveryInvalidField(t *testing.T) {
	doc := strings.NewReplacer("kind: NodeConfig", "kind: Other", "mountPoint: /var/lib/mvmd", "mountPoint: x").Replace(valid)

	_, err := config.Parse([]byte(doc))

	assert.ElementsMatch(t, []string{"kind", "spec.dataDisk.mountPoint"}, fields(t, err))
}

func TestParse_AcceptsAFormatBlankDataDiskNamedByLabel(t *testing.T) {
	doc := strings.Replace(valid, "label: NARUDATA", "label: NARUDATA\n    formatBlank: true", 1)
	require.NotEqual(t, valid, doc)

	cfg, err := config.Parse([]byte(doc))

	require.NoError(t, err)
	assert.True(t, cfg.Spec.DataDisk.FormatBlank)
}

func TestParse_ChecksAFileTemplateWhereItIsStoredSoABadOneNeverReachesABoot(t *testing.T) {
	good := strings.Replace(valid, "      mode: \"0600\"\n      content: |\n        {\"listen\": \":8080\"}", "      mode: \"0600\"\n      template: guest\n      content: |\n        {\"d\": {{json .guest_initrd.sha256}}}", 1)
	require.NotEqual(t, valid, good)
	cfg, err := config.Parse([]byte(good))
	require.NoError(t, err)
	assert.Equal(t, config.TemplateGuest, cfg.Spec.Files[0].Template)

	for name, doc := range map[string]string{
		"an unknown template": strings.Replace(good, "template: guest", "template: host", 1),
		"a broken template":   strings.Replace(good, "{{json .guest_initrd.sha256}}", "{{json", 1),
	} {
		_, err := config.Parse([]byte(doc))
		require.Error(t, err, name)
		assert.Contains(t, fields(t, err), "spec.files[0].template", name)
	}
}
