package config

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"strings"

	"github.com/garamsh/mvmd/lib/wire"
)

// guestDir is the directory of the booted image that holds the guest manifest and the files it names.
var guestDir = path.Dir(wire.GuestManifest) + "/"

// repin returns content with each digest it pins on a file of the guest manifest replaced by the
// manifest's, so a file stored with the digests of an earlier image is written with the booted one's.
// A digest is pinned as "sha256" beside "path", or as "<key>_sha256" beside "<key>". Content that is
// not one JSON value, or that pins nothing else than the manifest does, is returned as it stands. The
// manifest is read only for content that names guestDir.
func repin(content string, guest func() ([]byte, error)) ([]byte, error) {
	asIs := []byte(content)
	if !strings.Contains(content, guestDir) {
		return asIs, nil
	}
	doc, ok := decodeJSON(asIs)
	if !ok {
		return asIs, nil
	}
	raw, err := guest()
	if err != nil {
		return nil, err
	}
	manifest, ok := decodeJSON(raw)
	if !ok {
		return nil, errNotJSON
	}
	digests := map[string]string{}
	walkObjects(manifest, func(o map[string]any) {
		p, isPath := o["path"].(string)
		sum, isSum := o["sha256"].(string)
		if isPath && isSum {
			digests[p] = sum
		}
	})
	changed := false
	walkObjects(doc, func(o map[string]any) {
		for key, v := range o {
			p, isString := v.(string)
			sum, known := digests[p]
			if !isString || !known {
				continue
			}
			pin := key + "_sha256"
			if key == "path" {
				pin = "sha256"
			}
			if old, pinned := o[pin].(string); pinned && old != sum {
				o[pin], changed = sum, true
			}
		}
	})
	if !changed {
		return asIs, nil
	}
	return json.MarshalIndent(doc, "", "  ")
}

// decodeJSON is b as one JSON value, its numbers kept as they are written.
func decodeJSON(b []byte) (any, bool) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, false
	}
	_, err := d.Token()
	return v, err == io.EOF
}

// walkObjects calls f on every object of v.
func walkObjects(v any, f func(map[string]any)) {
	switch t := v.(type) {
	case map[string]any:
		f(t)
		for _, child := range t {
			walkObjects(child, f)
		}
	case []any:
		for _, child := range t {
			walkObjects(child, f)
		}
	}
}
