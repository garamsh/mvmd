package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	// ExtensionsRoot is the directory a system extension is mounted under, as ExtensionsRoot/<name>.
	ExtensionsRoot = "/usr/lib/naru/extensions"
	// OrchExtension is the extension that carries naru-orchd and naru-signer.
	OrchExtension = "naru-orch"
)

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Extension names a system extension image. A SHA256 pins the image by the digest of its file; an
// entry with none is resolved by init to the one stored image of its name built for init's own
// version (naru ADR 0084).
type Extension struct {
	Name   string `yaml:"name"`
	SHA256 string `yaml:"sha256,omitempty"`
}

// Dir returns the directory the extension is mounted on.
func (e Extension) Dir() string { return ExtensionsRoot + "/" + e.Name }

// Extension returns the first entry named name, and false when the configuration lists none. A
// name may have several entries, one per digest, each for another naru version.
func (s Spec) Extension(name string) (Extension, bool) {
	i := slices.IndexFunc(s.Extensions, func(e Extension) bool { return e.Name == name })
	if i < 0 {
		return Extension{}, false
	}
	return s.Extensions[i], true
}

// ExtensionOf returns the name of the extension svc runs from, and "" when its binary is not
// under ExtensionsRoot.
func ExtensionOf(svc Service) string {
	rest, ok := strings.CutPrefix(svc.Binary, ExtensionsRoot+"/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// extensions checks spec.extensions (a name may repeat with distinct digests, so that an upgrade
// and a rollback each find their own version's image, naru ADR 0055), and that spec.orch and spec.signer, and every service that
// runs from an extension, have the entry for it.
func (v *validation) extensions(spec Spec) {
	names := map[string]bool{}
	digests := map[string]bool{}
	unpinned := map[string]bool{}
	for i, e := range spec.Extensions {
		field := fmt.Sprintf("spec.extensions[%d]", i)
		if !nameRE.MatchString(e.Name) {
			v.fail(field+".name", "must be lowercase letters, digits and '-', at most 63 characters, got %q", e.Name)
		}
		switch {
		case e.SHA256 == "":
			if unpinned[e.Name] {
				v.fail(field+".name", "%q has more than one entry with no sha256", e.Name)
			}
			unpinned[e.Name] = true
		case !sha256RE.MatchString(e.SHA256):
			v.fail(field+".sha256", "must be 64 lowercase hex digits, the SHA-256 of the image, or absent, got %q", e.SHA256)
		case digests[e.SHA256]:
			v.fail(field+".sha256", "%q is listed twice", e.SHA256)
		}
		names[e.Name] = true
		if e.SHA256 != "" {
			digests[e.SHA256] = true
		}
	}
	if (spec.Orch != nil || spec.Signer != nil) && !names[OrchExtension] {
		section := "spec.orch"
		if spec.Orch == nil {
			section = "spec.signer"
		}
		v.fail("spec.extensions", "needs an entry named %s: %s runs naru-orchd and naru-signer from it", OrchExtension, section)
	}
	for i, svc := range spec.Services {
		if name := ExtensionOf(svc); name != "" && !names[name] {
			v.fail(fmt.Sprintf("spec.services[%d].binary", i), "runs from the extension %q, which spec.extensions does not list", name)
		}
	}
}
