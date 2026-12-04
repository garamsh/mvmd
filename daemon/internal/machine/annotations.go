package machine

import (
	"maps"
	"strings"
	"unicode/utf8"
)

// MaxAnnotationBytes is the most the keys and values of a Machine's
// annotations hold together (ADR 0073).
const MaxAnnotationBytes = 16 << 10

// validateAnnotations refuses annotations outside what the runtime API states:
// a key that is empty, a key or a value holding a NUL or bytes that are not
// UTF-8, and keys and values of more than MaxAnnotationBytes in all, counted in
// bytes and not in runes. A message names the key, never a value.
func validateAnnotations(annotations map[string]string) error {
	// The size is checked first, so a key named below is at most that long.
	total := 0
	for key, value := range annotations {
		total += len(key) + len(value)
	}
	if total > MaxAnnotationBytes {
		return fail(ErrInvalid, "annotations: %d bytes of keys and values, at most %d", total, MaxAnnotationBytes)
	}
	for key, value := range annotations {
		switch {
		case key == "":
			return fail(ErrInvalid, "annotations: a key is empty")
		case !utf8.ValidString(key):
			return fail(ErrInvalid, "annotations: key %q is not valid UTF-8", key)
		case !utf8.ValidString(value):
			return fail(ErrInvalid, "annotations: the value of key %q is not valid UTF-8", key)
		case strings.ContainsRune(key, 0):
			return fail(ErrInvalid, "annotations: key %q holds a NUL", key)
		case strings.ContainsRune(value, 0):
			return fail(ErrInvalid, "annotations: the value of key %q holds a NUL", key)
		}
	}
	return nil
}

// cloneAnnotations copies the map, and returns nil for an empty one so that
// "none" has one form whichever way a caller or a store spelled it.
func cloneAnnotations(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	return maps.Clone(in)
}
