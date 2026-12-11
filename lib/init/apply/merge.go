package apply

import (
	"fmt"
	"slices"
)

// deleteKey marks a keyed element of a patch that removes the element.
const deleteKey = "$patch"

// keyed names the lists a patch merges by key, and the key of each.
var keyed = map[string]string{
	"spec.services":       "name",
	"spec.files":          "path",
	"spec.network.routes": "to",
	"spec.registries":     "host",
	"spec.storage":        "name",
	"spec.extensions":     "sha256",
}

// keyedFallback names, for a list, the key of an element that lacks its first key: an entry of
// spec.extensions with no sha256 is an unpinned entry, identified by its name (naru ADR 0084).
var keyedFallback = map[string]string{
	"spec.extensions": "name",
}

// merge applies patch to target as a JSON merge patch (RFC 7386) with keyed
// lists, and returns the result. It changes neither argument. field is the
// path of target from the document root.
func merge(target, patch any, field string) (any, error) {
	p, ok := patch.(map[string]any)
	if !ok {
		return clone(patch), nil
	}
	t, _ := target.(map[string]any)
	out := map[string]any{}
	for k, v := range t {
		out[k] = clone(v)
	}
	for k, v := range p {
		path := join(field, k)
		switch list, isList := v.([]any); {
		case v == nil:
			delete(out, k)
		case isList && keyed[path] != "":
			existing, _ := out[k].([]any)
			merged, err := mergeKeyed(existing, list, keyed[path], keyedFallback[path], path)
			if err != nil {
				return nil, err
			}
			out[k] = merged
		default:
			m, err := merge(out[k], v, path)
			if err != nil {
				return nil, err
			}
			out[k] = m
		}
	}
	return out, nil
}

// ident is what identifies an element of a keyed list: the field that holds it and its value. The
// field keeps a key and its fallback apart by type, not by what they spell; for spec.extensions
// they cannot spell the same, since a name is at most 63 characters and a digest 64.
type ident struct{ field, value string }

// mergeKeyed merges the elements of patch into existing by key. An element
// with a new key is appended, one with "$patch": "delete" removes its element,
// and any other is merged into the element with the same key.
func mergeKeyed(existing, patch []any, key, fallback, field string) ([]any, error) {
	out := slices.Clone(existing)
	// identity is the key of an element, or the fallback when it has no key; the two never match
	// each other.
	identity := func(m map[string]any) ident {
		if s, _ := m[key].(string); s != "" {
			return ident{key, s}
		}
		if s, _ := m[fallback].(string); s != "" && fallback != "" {
			return ident{fallback, s}
		}
		return ident{}
	}
	find := func(id ident) int {
		return slices.IndexFunc(out, func(e any) bool {
			m, _ := e.(map[string]any)
			return identity(m) == id
		})
	}
	for i, e := range patch {
		el := fmt.Sprintf("%s[%d]", field, i)
		m, ok := e.(map[string]any)
		if !ok {
			return nil, &InvalidError{Fields: []string{el}, Message: "must be an object"}
		}
		id := identity(m)
		if id == (ident{}) {
			return nil, &InvalidError{Fields: []string{el + "." + key}, Message: missingKey(key, fallback)}
		}
		at := find(id)
		if op, has := m[deleteKey]; has {
			if op != "delete" {
				return nil, &InvalidError{Fields: []string{el + "." + deleteKey}, Message: fmt.Sprintf("must be %q, got %v", "delete", op)}
			}
			if at < 0 {
				return nil, &InvalidError{Fields: []string{el}, Message: fmt.Sprintf("deletes %q, which %s does not hold", id.value, field)}
			}
			out = slices.Delete(out, at, at+1)
			continue
		}
		if at < 0 {
			merged, err := merge(nil, m, el)
			if err != nil {
				return nil, err
			}
			out = append(out, merged)
			continue
		}
		merged, err := merge(out[at], m, el)
		if err != nil {
			return nil, err
		}
		out[at] = merged
	}
	return out, nil
}

func join(field, k string) string {
	if field == "" {
		return k
	}
	return field + "." + k
}

// clone returns a deep copy of a decoded document.
func clone(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[k] = clone(e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = clone(e)
		}
		return out
	}
	return v
}

// missingKey says what an element without an identity lacks.
func missingKey(key, fallback string) string {
	if fallback == "" {
		return fmt.Sprintf("must be the %s of the element", key)
	}
	return fmt.Sprintf("must be the %s of the element, or its %s where it has no %s", key, fallback, key)
}
