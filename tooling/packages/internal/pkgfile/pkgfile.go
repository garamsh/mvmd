// Package pkgfile reads what a .deb or an .rpm installs and runs: its name, version and
// dependencies, its files with their modes and owners, its maintainer scripts and, for a .deb, the
// files' contents. It reads the formats nfpm writes (packaging/build.sh) and needs neither dpkg nor
// rpm on the machine.
package pkgfile

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/cavaliergopher/rpm"
)

// The scripts a package runs, by the name nfpm's configuration gives them.
const (
	PostInstall = "postinstall"
	PreRemove   = "preremove"
	PostRemove  = "postremove"
)

// File is one file or directory a package installs.
type File struct {
	Mode  fs.FileMode
	Owner string
	Group string
	// Data is the file's contents, read from a .deb; an .rpm's are not read.
	Data []byte
}

// Package is what one package file holds.
type Package struct {
	Name    string
	Version string
	// Depends is each dependency as the format spells it: "mvmctl (= 1.0.0)" in a .deb, and
	// "mvmctl = 1.0.0-1" in an .rpm.
	Depends []string
	// Files is every regular file the package installs, by its absolute path. Directories are left
	// out: the two formats list them differently.
	Files map[string]File
	// Scripts is each maintainer script by PostInstall, PreRemove or PostRemove.
	Scripts map[string]string
}

// Read reads the package file at name, a .deb or an .rpm by its extension.
func Read(name string) (Package, error) {
	switch path.Ext(name) {
	case ".deb":
		return readDeb(name)
	case ".rpm":
		return readRPM(name)
	}
	return Package{}, fmt.Errorf("%s is neither a .deb nor an .rpm", name)
}

// debScripts names a .deb's maintainer scripts as nfpm's configuration does.
var debScripts = map[string]string{"postinst": PostInstall, "prerm": PreRemove, "postrm": PostRemove}

func readDeb(name string) (Package, error) {
	members, err := readAr(name)
	if err != nil {
		return Package{}, err
	}
	if got := string(members["debian-binary"]); got != "2.0\n" {
		return Package{}, fmt.Errorf("%s: debian-binary is %q, not 2.0", name, got)
	}
	p := Package{Files: map[string]File{}, Scripts: map[string]string{}}
	err = eachTarFile(members["control.tar.gz"], func(h *tar.Header, data []byte) {
		base := path.Base(h.Name)
		if base == "control" {
			p.Name, p.Version, p.Depends = parseControl(string(data))
		}
		if s, ok := debScripts[base]; ok {
			p.Scripts[s] = string(data)
		}
	})
	if err != nil {
		return Package{}, fmt.Errorf("%s: control.tar.gz: %w", name, err)
	}
	err = eachTarFile(members["data.tar.gz"], func(h *tar.Header, data []byte) {
		p.Files[path.Clean("/"+h.Name)] = File{Mode: h.FileInfo().Mode(), Owner: h.Uname, Group: h.Gname, Data: data}
	})
	if err != nil {
		return Package{}, fmt.Errorf("%s: data.tar.gz: %w", name, err)
	}
	if p.Name == "" {
		return Package{}, fmt.Errorf("%s: no control file names the package", name)
	}
	return p, nil
}

// readAr returns the members of the ar archive at name by their names.
func readAr(name string) (map[string][]byte, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	const magic = "!<arch>\n"
	if !bytes.HasPrefix(b, []byte(magic)) {
		return nil, fmt.Errorf("%s is not an ar archive", name)
	}
	members := map[string][]byte{}
	for rest := b[len(magic):]; len(rest) > 0; {
		if len(rest) < 60 {
			return nil, fmt.Errorf("%s: a member header is cut short", name)
		}
		member := strings.TrimSuffix(strings.TrimSpace(string(rest[:16])), "/")
		size, err := strconv.Atoi(strings.TrimSpace(string(rest[48:58])))
		if err != nil || size < 0 || 60+size > len(rest) {
			return nil, fmt.Errorf("%s: member %q has no readable size", name, member)
		}
		members[member] = rest[60 : 60+size]
		// Members start on an even offset.
		rest = rest[min(len(rest), 60+size+size%2):]
	}
	return members, nil
}

// eachTarFile calls f with each regular file of the gzipped tar b.
func eachTarFile(b []byte, f func(*tar.Header, []byte)) error {
	if b == nil {
		return errors.New("absent")
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(t)
		if err != nil {
			return err
		}
		f(h, data)
	}
}

// parseControl reads the package, version and dependencies of a .deb's control file.
func parseControl(control string) (name, version string, depends []string) {
	s := bufio.NewScanner(strings.NewReader(control))
	for s.Scan() {
		key, value, _ := strings.Cut(s.Text(), ":")
		value = strings.TrimSpace(value)
		switch key {
		case "Package":
			name = value
		case "Version":
			version = value
		case "Depends":
			for d := range strings.SplitSeq(value, ",") {
				depends = append(depends, strings.TrimSpace(d))
			}
		}
	}
	return name, version, depends
}

// The header tags of an rpm's scripts (rpm's lib/rpmtag.h).
var rpmScripts = map[int]string{1024: PostInstall, 1025: PreRemove, 1026: PostRemove}

func readRPM(name string) (Package, error) {
	r, err := rpm.Open(name)
	if err != nil {
		return Package{}, fmt.Errorf("%s: %w", name, err)
	}
	p := Package{Name: r.Name(), Version: r.Version() + "-" + r.Release(), Files: map[string]File{}, Scripts: map[string]string{}}
	for _, d := range r.Requires() {
		// rpm adds what the scripts and the format need, such as /bin/sh and rpmlib(...).
		if strings.HasPrefix(d.Name(), "/") || strings.HasPrefix(d.Name(), "rpmlib(") {
			continue
		}
		p.Depends = append(p.Depends, rpmDependency(d))
	}
	for _, f := range r.Files() {
		if f.Mode().IsRegular() {
			p.Files[f.Name()] = File{Mode: f.Mode(), Owner: f.Owner(), Group: f.Group()}
		}
	}
	for tag, s := range rpmScripts {
		if t := r.Header.GetTag(tag); t != nil {
			p.Scripts[s] = t.String()
		}
	}
	return p, nil
}

// rpmDependency spells d as rpm -qR does: the name, then the comparison and the version-release.
func rpmDependency(d rpm.Dependency) string {
	ops := []struct {
		flag int
		op   string
	}{{rpm.DepFlagLesserOrEqual, "<="}, {rpm.DepFlagGreaterOrEqual, ">="}, {rpm.DepFlagLesser, "<"}, {rpm.DepFlagGreater, ">"}, {rpm.DepFlagEqual, "="}}
	var s strings.Builder
	s.WriteString(d.Name())
	for _, o := range ops {
		if d.Flags()&o.flag == o.flag && d.Version() != "" {
			s.WriteString(" " + o.op + " " + d.Version())
			if d.Release() != "" {
				s.WriteString("-" + d.Release())
			}
			break
		}
	}
	return s.String()
}
