package command

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/pflag"

	"github.com/garamsh/mvmd/lib/atomicfile"
	"github.com/garamsh/mvmd/lib/init/config"
)

// genMvmdConfig renders mvmd's configuration on a packaged host (ADR 0080): the operator's template
// executed over the installed guest manifest, the same template language init renders a naru host's
// mvmd configuration in. guest.json is the one place the mvm-guest package names its kernel, initrds
// and their digests, and each mvm-vmm-* package's vmm.json the one place it names its VMM binary and
// digest (ADR 0087), so an upgrade that changes them changes the configuration at the next start of
// mvmd.service and the operator's template never carries a digest to drift.
func genMvmdConfig(fs *pflag.FlagSet) runner {
	var tmpl, guest, vmmDir, out string
	fs.StringVar(&tmpl, "template", "", "the operator's template of mvmd's configuration, a Go text/template whose json function writes a value as JSON")
	fs.StringVar(&guest, "guest", "", "the guest manifest the template is executed over (the mvm-guest package installs /usr/lib/mvmd/guest/guest.json)")
	fs.StringVar(&vmmDir, "vmm-dir", "", "the directory of the installed VMMs, each a subdirectory holding vmm.json, which the template reads as .vmm.<subdirectory> (the mvm-vmm-* packages install /usr/lib/mvmd/vmm/<name>/vmm.json); without it the template has no .vmm")
	fs.StringVar(&out, "out", "", "the configuration to write, 0600, replaced whole")
	return func(args []string, stdout, stderr io.Writer) error {
		if err := require(fs, "template", "guest", "out"); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("gen mvmd-config takes no argument")
		}
		content, err := os.ReadFile(tmpl)
		if err != nil {
			return err
		}
		f := config.File{Path: out, Content: string(content), Template: config.TemplateGuest}
		b, err := f.Render(func() ([]byte, error) { return templateData(guest, vmmDir) })
		if err != nil {
			return err
		}
		if !json.Valid(b) {
			return fmt.Errorf("%s rendered over %s is not JSON", tmpl, guest)
		}
		if err := atomicfile.Write(out, b, 0o600); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "wrote %s\n", out)
		return nil
	}
}

// templateData is what the template is executed over, as JSON: the guest manifest at guest and,
// when vmmDir is given, the key vmm with the VMMs installed there.
func templateData(guest, vmmDir string) ([]byte, error) {
	raw, err := os.ReadFile(guest)
	if err != nil || vmmDir == "" {
		return raw, err
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("%s is not a JSON object: %w", guest, err)
	}
	if _, ok := data["vmm"]; ok {
		return nil, fmt.Errorf("%s has the key vmm, which --vmm-dir gives", guest)
	}
	vmms, err := readVMMs(vmmDir)
	if err != nil {
		return nil, err
	}
	data["vmm"] = vmms
	return json.Marshal(data)
}

// vmmManifest is the vmm.json an mvm-vmm-* package installs: the upstream version it carries and
// the binary's path and SHA-256 (ADR 0087).
type vmmManifest struct {
	Version string `json:"version"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
}

// readVMMs reads dir/<name>/vmm.json for each subdirectory of dir, by name. A dir that does not exist
// is a host with no VMM package installed, and gives none; a subdirectory without a vmm.json, or
// one whose vmm.json is not a manifest, is an error that names it.
func readVMMs(dir string) (map[string]vmmManifest, error) {
	vmms := map[string]vmmManifest{}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return vmms, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name(), "vmm.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var m vmmManifest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		switch {
		case m.Version == "":
			return nil, fmt.Errorf("%s names no version", path)
		case !filepath.IsAbs(m.Path) || filepath.Clean(m.Path) != m.Path:
			return nil, fmt.Errorf("%s: the path %q is not absolute and clean", path, m.Path)
		case !sha256RE.MatchString(m.SHA256):
			return nil, fmt.Errorf("%s: the digest %q is not 64 lowercase hex digits", path, m.SHA256)
		}
		vmms[e.Name()] = m
	}
	return vmms, nil
}

