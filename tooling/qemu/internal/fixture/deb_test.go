package fixture

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/ulikunitz/xz"
)

// entry is a member of a test package's data.tar.xz.
type entry struct {
	name, body, link string
	typ              byte
}

// writeDeb writes a .deb at path whose ar members are named members, each data.tar.xz holding
// entries and the others empty.
func writeDeb(t *testing.T, path string, members []string, entries ...entry) {
	t.Helper()
	var data bytes.Buffer
	xw, err := xz.NewWriter(&data)
	require.NoError(t, err)
	tw := tar.NewWriter(xw)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Mode: 0o755, Size: int64(len(e.body))}
		require.NoError(t, tw.WriteHeader(h))
		_, err := tw.Write([]byte(e.body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, xw.Close())

	var deb bytes.Buffer
	deb.WriteString("!<arch>\n")
	for _, m := range members {
		body := []byte("2.0\n")
		if m == "data.tar.xz" {
			body = data.Bytes()
		}
		fmt.Fprintf(&deb, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", m, "0", "0", "0", "100644", len(body))
		deb.Write(body)
		if len(body)%2 == 1 {
			deb.WriteByte('\n')
		}
	}
	require.NoError(t, os.WriteFile(path, deb.Bytes(), 0o644))
}

// layerFiles is each entry of the tar archive layer: its name, and its body or the target of a link.
func layerFiles(t *testing.T, layer []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(layer))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		require.NoError(t, err)
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		switch h.Typeflag {
		case tar.TypeSymlink:
			out[h.Name] = "-> " + h.Linkname
		case tar.TypeLink:
			out[h.Name] = "= " + h.Linkname
		case tar.TypeDir:
			out[h.Name] = "dir"
		default:
			out[h.Name] = string(body)
		}
	}
}

func TestDebLayer_HoldsWhatThePackagesInstallWithTheMergedUsrLinks(t *testing.T) {
	dir := t.TempDir()
	members := []string{"debian-binary", "control.tar.xz", "data.tar.xz"}
	first, second := filepath.Join(dir, "a.deb"), filepath.Join(dir, "b.deb")
	writeDeb(t, first, members,
		entry{name: "./", typ: tar.TypeDir},
		entry{name: "./usr/", typ: tar.TypeDir},
		entry{name: "./usr/bin/curl", typ: tar.TypeReg, body: "curl"},
		entry{name: "./usr/bin/curl-alias", typ: tar.TypeSymlink, link: "curl"},
		entry{name: "./usr/lib/git-core/git-remote-https", typ: tar.TypeLink, link: "./usr/bin/curl"},
	)
	// A data member after the others, odd sizes between them, and a path the first ships.
	writeDeb(t, second, []string{"debian-binary", "control.tar.xz", "_extra", "data.tar.xz"},
		entry{name: "./usr/", typ: tar.TypeDir},
		entry{name: "./usr/bin/curl", typ: tar.TypeReg, body: "second"},
		entry{name: "./usr/bin/git", typ: tar.TypeReg, body: "git"},
	)

	layer, err := DebLayer([]string{first, second})
	require.NoError(t, err)

	assert.Equal(t, map[string]string{
		"lib":                               "-> usr/lib",
		"lib64":                             "-> usr/lib64",
		"usr":                               "dir",
		"usr/bin/curl":                      "curl",
		"usr/bin/curl-alias":                "-> curl",
		"usr/lib/git-core/git-remote-https": "= usr/bin/curl",
		"usr/bin/git":                       "git",
	}, layerFiles(t, layer), "the second package's curl is not kept over the first's")
}

func TestDebLayer_RefusesAPackageWithNoDataMember(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.deb"), filepath.Join(dir, "bad.deb")
	writeDeb(t, good, []string{"debian-binary", "data.tar.xz"}, entry{name: "./usr/bin/curl", typ: tar.TypeReg, body: "curl"})
	writeDeb(t, bad, []string{"debian-binary", "data.tar.zst"})

	_, err := DebLayer([]string{good})
	require.NoError(t, err, "control: the same package with its data.tar.xz")
	_, err = DebLayer([]string{good, bad})
	require.Error(t, err)
	assert.Contains(t, err.Error(), bad+": no member data.tar.xz")
}
