package egressapi

import (
	"fmt"
	"strings"
)

// The bounds of a secret and of a workspace's bindings, as the Machine API's: a secret names
// 1 to MaxHosts hosts.
const (
	// MaxBindings is the most placeholders a workspace binds.
	MaxBindings = 64
	// MaxPlaceholder is the longest a placeholder may be.
	MaxPlaceholder = 256
	// MaxValue is the longest a secret's value may be, in bytes: it goes in a header value, which
	// upstream servers commonly bound at 8 to 16 KiB for the whole header block.
	MaxValue = 8 << 10
)

// Value is a secret's value. It prints as <set>, never as itself, so a value that reaches a log
// line or an error by mistake shows only that it is there (ADR 0081 item 8).
type Value string

// String returns "<set>", or "" for the empty value, which is a value the gateway lacks.
func (v Value) String() string {
	if v == "" {
		return ""
	}
	return "<set>"
}

// GoString is String, for %#v.
func (v Value) GoString() string { return v.String() }

// SecretRef names a secret: the caller that owns it and its name among that caller's secrets
// (ADR 0081 item 6), each a DNS label.
type SecretRef struct {
	Caller string `json:"caller"`
	Name   string `json:"name"`
}

// Secret is a secret the table's workspaces bind: its name, with its caller, the destination hosts
// it may be put in for, each as ParseDestination takes it, its value, and whether it may also be
// put in a request's body and in its URL query, both off by default since an allowed host that
// echoes what it is sent would hand the workspace the value (ADR 0083 item 5). An empty value is
// one the gateway lacks: it refuses the requests that need it (ADR 0081 item 9).
type Secret struct {
	SecretRef
	Hosts []string `json:"hosts"`
	Value Value    `json:"value,omitempty"`
	Body  bool     `json:"body,omitempty"`
	Query bool     `json:"query,omitempty"`
}

// Bound is one placeholder a workspace binds, with what the gateway puts in for it: the secret's
// name, its destinations, its value and its two opt-ins.
type Bound struct {
	Placeholder string
	Secret      SecretRef
	Hosts       []Destination
	Value       Value
	Body        bool
	Query       bool
}

// Allows reports whether one of b's secret's destinations matches host and port.
func (b Bound) Allows(host string, port uint16) bool {
	for _, d := range b.Hosts {
		if d.Matches(host, port) {
			return true
		}
	}
	return false
}

// String returns the secret's name as caller/name, which is what a record holds of it.
func (r SecretRef) String() string { return r.Caller + "/" + r.Name }

// Binding binds a placeholder, a string the workspace sends, to a secret.
type Binding struct {
	Placeholder string    `json:"placeholder"`
	Secret      SecretRef `json:"secret"`
}

// checkSecrets returns each secret by its name, as a Bound without its placeholder, or refuses a
// secret whose caller or name is not a DNS label, one named twice, one whose hosts are not 1 to
// MaxHosts destinations, and one whose value is longer than MaxValue or holds a control character,
// since the value goes in a header value, where a line break would start another header.
func checkSecrets(secrets []Secret) (map[SecretRef]Bound, error) {
	byRef := make(map[SecretRef]Bound, len(secrets))
	for i, s := range secrets {
		_, named := byRef[s.SecretRef]
		switch {
		case !label.MatchString(s.Caller), !label.MatchString(s.Name):
			return nil, fmt.Errorf("secrets[%d]: the caller %q or the name %q is not a DNS label", i, s.Caller, s.Name)
		case named:
			return nil, fmt.Errorf("secrets[%d]: %s/%s is named twice", i, s.Caller, s.Name)
		case len(s.Hosts) == 0 || len(s.Hosts) > MaxHosts:
			return nil, fmt.Errorf("secrets[%d]: names no host or more than %d", i, MaxHosts)
		case len(s.Value) > MaxValue:
			return nil, fmt.Errorf("secrets[%d]: the value is longer than %d bytes", i, MaxValue)
		case strings.ContainsFunc(string(s.Value), func(c rune) bool { return c < ' ' && c != '\t' || c == 0x7f }):
			return nil, fmt.Errorf("secrets[%d]: the value holds a control character", i)
		}
		ds := make([]Destination, 0, len(s.Hosts))
		for j, h := range s.Hosts {
			d, err := ParseDestination(h)
			if err != nil {
				return nil, fmt.Errorf("secrets[%d].hosts[%d]: %w", i, j, err)
			}
			ds = append(ds, d)
		}
		byRef[s.SecretRef] = Bound{Secret: s.SecretRef, Hosts: ds, Value: s.Value, Body: s.Body, Query: s.Query}
	}
	return byRef, nil
}

// checkBindings returns what bs bind, or refuses more than MaxBindings
// bindings, a placeholder that is not 1 to MaxPlaceholder visible ASCII characters or that is or
// holds another, since a secret is put in place of each exact occurrence of one, and a binding to
// a secret the table does not hold. These are the Machine API's checks of a spec's bindings,
// stated again here because the gateway imports no API but this one.
func checkBindings(bs []Binding, secrets map[SecretRef]Bound) ([]Bound, error) {
	if len(bs) > MaxBindings {
		return nil, fmt.Errorf("binds more than %d placeholders", MaxBindings)
	}
	bound := make([]Bound, 0, len(bs))
	for i, b := range bs {
		if b.Placeholder == "" || len(b.Placeholder) > MaxPlaceholder ||
			strings.ContainsFunc(b.Placeholder, func(c rune) bool { return c <= ' ' || c > '~' }) {
			return nil, fmt.Errorf("bindings[%d]: the placeholder is not 1 to %d visible ASCII characters", i, MaxPlaceholder)
		}
		for _, o := range bs[:i] {
			if strings.Contains(o.Placeholder, b.Placeholder) || strings.Contains(b.Placeholder, o.Placeholder) {
				return nil, fmt.Errorf("bindings[%d]: the placeholder is or holds another binding's, or another holds it", i)
			}
		}
		s, ok := secrets[b.Secret]
		if !ok {
			return nil, fmt.Errorf("bindings[%d]: binds %s/%s, which the table holds no secret of", i, b.Secret.Caller, b.Secret.Name)
		}
		s.Placeholder = b.Placeholder
		bound = append(bound, s)
	}
	return bound, nil
}
