package inventory

import (
	"fmt"

	"go.yaml.in/yaml/v3"

	"github.com/garamsh/naru/lib/layout"
)

// retiredProfileGuest is the field a profile stored before naru ADR 0106 holds: the guest digests, which
// init now reads from the booted image.
const retiredProfileGuest = "guest"

// parseStored reads the profile the store holds as an admission does: without the retired guest
// field, and otherwise as strictly as a write.
func parseStored(b []byte) (layout.HostProfile, error) {
	p, err := layout.ParseHostProfile(withoutRetired(b))
	if err != nil {
		return layout.HostProfile{}, unreadable(err)
	}
	return p, nil
}

// unreadable is ErrConflict for a stored profile that does not parse, and names the fix.
func unreadable(err error) error {
	return fmt.Errorf("%w: the stored host profile: %v; set it again with naructl host profile set", ErrConflict, err)
}

// withoutRetired is b without its retired fields, and b itself when it has none or is no mapping,
// which the parser then reports.
func withoutRetired(b []byte) []byte {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return b
	}
	m := doc.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != retiredProfileGuest {
			continue
		}
		m.Content = append(m.Content[:i], m.Content[i+2:]...)
		out, err := yaml.Marshal(&doc)
		if err != nil {
			return b
		}
		return out
	}
	return b
}
