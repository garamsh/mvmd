package fixture

import (
	"archive/tar"
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/ulikunitz/xz"
)

// DebLayer is the uncompressed tar archive of the files the Debian packages debs (paths of .deb
// files) install, as `dpkg-deb -x` would lay them out over an empty root, with the merged /usr's
// lib and lib64 links Debian's base-files makes, so the dynamic loader each binary names,
// /lib64/ld-linux-x86-64.so.2, resolves. Maintainer scripts are not run: the layer holds what the
// packages ship and nothing they would make when configured. A path two packages ship is kept from
// the first.
func DebLayer(debs []string) ([]byte, error) {
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	seen := map[string]bool{}
	mod := time.Unix(1_700_000_000, 0)
	for _, h := range []*tar.Header{
		{Name: "lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib", Mode: 0o777, ModTime: mod, Format: tar.FormatPAX},
		{Name: "lib64", Typeflag: tar.TypeSymlink, Linkname: "usr/lib64", Mode: 0o777, ModTime: mod, Format: tar.FormatPAX},
	} {
		seen[h.Name] = true
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
	}
	for _, deb := range debs {
		if err := copyDebData(deb, tw, seen); err != nil {
			return nil, fmt.Errorf("%s: %w", deb, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// copyDebData copies the entries of the .deb's data.tar.xz to tw, named without the leading "./",
// skipping those seen already.
func copyDebData(deb string, tw *tar.Writer, seen map[string]bool) error {
	f, err := os.Open(deb)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	data, err := arMember(bufio.NewReader(f), "data.tar.xz")
	if err != nil {
		return err
	}
	xr, err := xz.NewReader(data)
	if err != nil {
		return fmt.Errorf("data.tar.xz: %w", err)
	}
	tr := tar.NewReader(xr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("data.tar.xz: %w", err)
		}
		name := strings.TrimSuffix(path.Clean(strings.TrimPrefix(h.Name, "./")), "/")
		if name == "." || seen[name] {
			continue
		}
		seen[name] = true
		h.Name = name
		if h.Typeflag == tar.TypeLink {
			h.Linkname = path.Clean(strings.TrimPrefix(h.Linkname, "./"))
		}
		h.Format = tar.FormatPAX
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := io.Copy(tw, tr); err != nil {
			return err
		}
	}
}

// arMember returns a reader of the member called name of the ar archive r, the form a .deb is.
func arMember(r io.Reader, name string) (io.Reader, error) {
	magic := make([]byte, 8)
	if _, err := io.ReadFull(r, magic); err != nil || string(magic) != "!<arch>\n" {
		return nil, errors.New("not an ar archive")
	}
	header := make([]byte, 60)
	for {
		if _, err := io.ReadFull(r, header); err != nil {
			return nil, fmt.Errorf("no member %s", name)
		}
		member := strings.TrimSuffix(strings.TrimSpace(string(header[0:16])), "/")
		size, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
		if err != nil || size < 0 {
			return nil, fmt.Errorf("member %q has no size", member)
		}
		if member == name {
			return io.LimitReader(r, size), nil
		}
		// Members are padded to an even size.
		if _, err := io.CopyN(io.Discard, r, size+size%2); err != nil {
			return nil, err
		}
	}
}
