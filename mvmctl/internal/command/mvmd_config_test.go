package command_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mvmdGuest = `{
  "kernels": {"naru": {"path": "/usr/lib/mvmd/guest/kernels/naru/vmlinux", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"}},
  "default_kernel": "naru",
  "guest_initrd": {"path": "/usr/lib/mvmd/guest/guest-initrd.cpio", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"},
  "converter_initrd": {"path": "/usr/lib/mvmd/guest/converter-initrd.cpio", "sha256": "3333333333333333333333333333333333333333333333333333333333333333"}
}`

func writeIn(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

// The template the mvmd package ships renders over the guest manifest into mvmd's configuration,
// carrying the manifest's paths and digests.
func TestGenMvmdConfig_RendersThePackagedTemplate(t *testing.T) {
	dir := t.TempDir()
	guest := writeIn(t, dir, "guest.json", mvmdGuest)
	out := filepath.Join(dir, "run", "mvmd.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(out), 0o755))

	got, err := run(t, "gen", "mvmd-config", "--template", "../../../packaging/mvmd.json.tmpl", "--guest", guest, "--out", out)
	require.NoError(t, err, got)
	assert.Equal(t, "wrote "+out+"\n", got)

	fi, err := os.Stat(out)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	var cfg struct {
		Firecracker struct {
			Kernels       map[string]struct{ Path, SHA256 string } `json:"kernels"`
			DefaultKernel string                                   `json:"default_kernel"`
			Initrd        string                                   `json:"initrd"`
			InitrdSHA256  string                                   `json:"initrd_sha256"`
		} `json:"firecracker"`
		Conversion struct {
			Kernel       string `json:"kernel"`
			KernelSHA256 string `json:"kernel_sha256"`
			Initrd       string `json:"initrd"`
		} `json:"conversion"`
	}
	require.NoError(t, json.Unmarshal(raw, &cfg))
	assert.Equal(t, "naru", cfg.Firecracker.DefaultKernel)
	assert.Equal(t, "/usr/lib/mvmd/guest/kernels/naru/vmlinux", cfg.Firecracker.Kernels["naru"].Path)
	assert.Equal(t, "/usr/lib/mvmd/guest/guest-initrd.cpio", cfg.Firecracker.Initrd)
	assert.Equal(t, "2222222222222222222222222222222222222222222222222222222222222222", cfg.Firecracker.InitrdSHA256)
	assert.Equal(t, "/usr/lib/mvmd/guest/kernels/naru/vmlinux", cfg.Conversion.Kernel)
	assert.Equal(t, "1111111111111111111111111111111111111111111111111111111111111111", cfg.Conversion.KernelSHA256)
	assert.Equal(t, "/usr/lib/mvmd/guest/converter-initrd.cpio", cfg.Conversion.Initrd)
}

// A template that names a key the manifest lacks, or that renders something other than JSON, writes
// nothing and leaves the configuration of the last start as it was. The control is the same
// template with the key the manifest has, written as JSON, which replaces the file.
func TestGenMvmdConfig_Refuses(t *testing.T) {
	dir := t.TempDir()
	guest := writeIn(t, dir, "guest.json", mvmdGuest)
	control := writeIn(t, dir, "control.tmpl", `{"kernel": {{json .default_kernel}}}`)
	out := writeIn(t, dir, "mvmd.json", "last start")
	got, err := run(t, "gen", "mvmd-config", "--template", control, "--guest", guest, "--out", out)
	require.NoError(t, err, got)
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	require.JSONEq(t, `{"kernel": "naru"}`, string(raw))

	for name, tc := range map[string]struct{ template, want string }{
		"missing key": {`{"kernel": {{json .no_such_key}}}`, `map has no entry for key "no_such_key"`},
		"not JSON":    {`{"kernel": {{.default_kernel}}}`, "is not JSON"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			guest := writeIn(t, dir, "guest.json", mvmdGuest)
			tmpl := writeIn(t, dir, "mvmd.json.tmpl", tc.template)
			out := writeIn(t, dir, "mvmd.json", "last start")

			got, err := run(t, "gen", "mvmd-config", "--template", tmpl, "--guest", guest, "--out", out)
			require.Error(t, err)
			assert.Contains(t, got, tc.want)
			raw, err := os.ReadFile(out)
			require.NoError(t, err)
			assert.Equal(t, "last start", string(raw))
		})
	}
}

func TestGenMvmdConfig_NeedsEveryFlag(t *testing.T) {
	_, err := run(t, "gen", "mvmd-config", "--template", "t", "--guest", "g")
	require.EqualError(t, err, "--out is required")
}
