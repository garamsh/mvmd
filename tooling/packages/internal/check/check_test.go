package check_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/tooling/packages/internal/check"
)

const tag = "v0.1.0-rc.1"

// build runs packaging/build.sh, as make packages does, on stand-in programs and guest files, and
// returns the directory it wrote the packages to.
func build(t *testing.T) string {
	t.Helper()
	in := t.TempDir()
	for _, b := range []string{"mvmd", "mvmd-supervisor", "mvm-hostd", "mvm-signer", "mvm-orchd", "mvm-proxy", "mvm-egress", "mvmctl"} {
		write(t, filepath.Join(in, "bin", b), "#!/bin/sh\necho "+b+"\n", 0o755)
	}
	for _, g := range []string{"vmlinux", "kernel.config", "guest-initrd.cpio", "converter-initrd.cpio"} {
		write(t, filepath.Join(in, "guest", g), "stand-in "+g+"\n", 0o644)
	}
	out := t.TempDir()
	cmd := exec.Command("../../../../packaging/build.sh", tag, in, out)
	b, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", b)
	return out
}

func write(t *testing.T, name, content string, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(name), 0o755))
	require.NoError(t, os.WriteFile(name, []byte(content), mode))
}

func TestDir_AcceptsEveryPackageTheBuildWrites(t *testing.T) {
	lines, err := check.Dir(build(t), tag)
	require.NoError(t, err)
	require.Len(t, lines, 8)
	for i, name := range []string{"mvmctl", "mvm-guest", "mvmd", "mvm-hostd", "mvm-signer", "mvm-orchd", "mvm-proxy", "mvm-egress"} {
		require.True(t, strings.HasPrefix(lines[i], name+" 0.1.0~rc.1: "), lines[i])
	}
}

func TestDir_RefusesAUnitSystemdWarnsAbout(t *testing.T) {
	built := build(t)
	// The control: the same packages, unchanged, pass.
	_, err := check.Dir(built, tag)
	require.NoError(t, err)

	deb := filepath.Join(built, "mvm-proxy_0.1.0~rc.1_amd64.deb")
	rewriteDebFile(t, deb, "./usr/lib/systemd/system/mvm-proxy.service", func(s string) string { return s + "Bogus=1\n" })
	_, err = check.Dir(built, tag)
	require.ErrorContains(t, err, "systemd-analyze verify mvm-proxy.service")
	require.ErrorContains(t, err, "Unknown key name 'Bogus'")
}

func TestDir_RefusesASystemUserWhoseIDIsNotTheOneWireNames(t *testing.T) {
	built := build(t)
	_, err := check.Dir(built, tag)
	require.NoError(t, err, "the control: the packages as built")

	deb := filepath.Join(built, "mvm-egress_0.1.0~rc.1_amd64.deb")
	rewriteDebFile(t, deb, "./usr/lib/sysusers.d/mvm-egress.conf", func(s string) string {
		return strings.Replace(s, "u mvm-egress 6004 ", "u mvm-egress 6005 ", 1)
	})
	_, err = check.Dir(built, tag)
	require.EqualError(t, err, "mvm-egress: /usr/lib/sysusers.d/mvm-egress.conf does not make the user mvm-egress with the ID 6004")
}

func TestDir_RefusesAnRPMWhoseLicenceIsNotTheOneADR0085Names(t *testing.T) {
	built := build(t)
	_, err := check.Dir(built, tag)
	require.NoError(t, err, "the control: the packages as built")

	// The License tag's string, replaced in place by one of the same length, so the header's
	// offsets stay right.
	rpm := filepath.Join(built, "mvmd-0.1.0~rc.1-1.x86_64.rpm")
	b, err := os.ReadFile(rpm)
	require.NoError(t, err)
	old := []byte("LicenseRef-Proprietary")
	require.Equal(t, 1, bytes.Count(b, old), "the .rpm holds the licence once")
	other := append([]byte("Apache-2.0"), make([]byte, len(old)-len("Apache-2.0"))...)
	require.NoError(t, os.WriteFile(rpm, bytes.Replace(b, old, other, 1), 0o644))
	_, err = check.Dir(built, tag)
	require.EqualError(t, err, `mvmd 0.1.0~rc.1-1: the .rpm's licence is "Apache-2.0", not "LicenseRef-Proprietary"`)
}

func TestDir_RefusesADirectoryWithoutEveryPackage(t *testing.T) {
	built := build(t)
	_, err := check.Dir(built, tag)
	require.NoError(t, err, "the control: the directory as built")
	require.NoError(t, os.Remove(filepath.Join(built, "mvm-guest-0.1.0~rc.1-1.x86_64.rpm")))
	_, err = check.Dir(built, tag)
	require.EqualError(t, err, "mvm-guest-0.1.0~rc.1-1.x86_64.rpm is missing")
}

// rewriteDebFile replaces the file member of the .deb's data.tar.gz with edit of its contents, so
// a test can change what one package installs.
func rewriteDebFile(t *testing.T, deb, member string, edit func(string) string) {
	t.Helper()
	b, err := os.ReadFile(deb)
	require.NoError(t, err)
	const magic = "!<arch>\n"
	require.True(t, bytes.HasPrefix(b, []byte(magic)))
	var out bytes.Buffer
	out.WriteString(magic)
	found := false
	for rest := b[len(magic):]; len(rest) > 0; {
		name := strings.TrimSpace(string(rest[:16]))
		var size int
		_, err := fmt.Sscan(string(rest[48:58]), &size)
		require.NoError(t, err)
		body := rest[60 : 60+size]
		rest = rest[min(len(rest), 60+size+size%2):]
		if name == "data.tar.gz" {
			body, found = rewriteTar(t, body, member, edit), true
		}
		fmt.Fprintf(&out, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "100644", len(body))
		out.Write(body)
		if len(body)%2 == 1 {
			out.WriteByte('\n')
		}
	}
	require.True(t, found, "no data.tar.gz in %s", deb)
	require.NoError(t, os.WriteFile(deb, out.Bytes(), 0o644))
}

func rewriteTar(t *testing.T, gz []byte, member string, edit func(string) string) []byte {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(gz))
	require.NoError(t, err)
	r := tar.NewReader(z)
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	w := tar.NewWriter(zw)
	edited := false
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		data, err := io.ReadAll(r)
		require.NoError(t, err)
		if h.Name == member {
			data, edited = []byte(edit(string(data))), true
			h.Size = int64(len(data))
		}
		require.NoError(t, w.WriteHeader(h))
		_, err = w.Write(data)
		require.NoError(t, err)
	}
	require.True(t, edited, "no %s in data.tar.gz", member)
	require.NoError(t, w.Close())
	require.NoError(t, zw.Close())
	return b.Bytes()
}
