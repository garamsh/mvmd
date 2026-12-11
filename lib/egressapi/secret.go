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
)

// SecretRef names a secret: the caller that owns it and its name among that caller's secrets
// (ADR 0081 item 6), each a DNS label.
type SecretRef struct {
	Caller string `json:"caller"`
	Name   string `json:"name"`
}

// Secret is a secret the table's workspaces bind: its name, with its caller, and the destination
// hosts it may be put in for, each as ParseDestination takes it. Its value is not part of the
// table yet.
type Secret struct {
	SecretRef
	Hosts []string `json:"hosts"`
}

// Binding binds a placeholder, a string the workspace sends, to a secret.
type Binding struct {
	Placeholder string    `json:"placeholder"`
	Secret      SecretRef `json:"secret"`
}

// checkSecrets returns each secret's destinations by its name, or refuses a secret whose caller or
// name is not a DNS label, one named twice, and one whose hosts are not 1 to MaxHosts destinations.
func checkSecrets(secrets []Secret) (map[SecretRef][]Destination, error) {
	byRef := make(map[SecretRef][]Destination, len(secrets))
	for i, s := range secrets {
		switch {
		case !label.MatchString(s.Caller), !label.MatchString(s.Name):
			return nil, fmt.Errorf("secrets[%d]: the caller %q or the name %q is not a DNS label", i, s.Caller, s.Name)
		case byRef[s.SecretRef] != nil:
			return nil, fmt.Errorf("secrets[%d]: %s/%s is named twice", i, s.Caller, s.Name)
		case len(s.Hosts) == 0 || len(s.Hosts) > MaxHosts:
			return nil, fmt.Errorf("secrets[%d]: names no host or more than %d", i, MaxHosts)
		}
		ds := make([]Destination, 0, len(s.Hosts))
		for j, h := range s.Hosts {
			d, err := ParseDestination(h)
			if err != nil {
				return nil, fmt.Errorf("secrets[%d].hosts[%d]: %w", i, j, err)
			}
			ds = append(ds, d)
		}
		byRef[s.SecretRef] = ds
	}
	return byRef, nil
}

// checkBindings returns the destinations of the secrets bs bind, or refuses more than MaxBindings
// bindings, a placeholder that is not 1 to MaxPlaceholder visible ASCII characters or that is or
// holds another, since a secret is put in place of each exact occurrence of one, and a binding to
// a secret the table does not hold. These are the Machine API's checks of a spec's bindings,
// stated again here because the gateway imports no API but this one.
func checkBindings(bs []Binding, secrets map[SecretRef][]Destination) ([]Destination, error) {
	if len(bs) > MaxBindings {
		return nil, fmt.Errorf("binds more than %d placeholders", MaxBindings)
	}
	var bound []Destination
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
		ds, ok := secrets[b.Secret]
		if !ok {
			return nil, fmt.Errorf("bindings[%d]: binds %s/%s, which the table holds no secret of", i, b.Secret.Caller, b.Secret.Name)
		}
		bound = append(bound, ds...)
	}
	return bound, nil
}
