package machineapi

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// SecretRequest is the body of PUT .../secrets/{name}: the value, and the destination hosts the
// egress gateway may put it in a request to (ADR 0081 item 6). A PUT replaces both.
type SecretRequest struct {
	Value string   `json:"value"`
	Hosts []string `json:"hosts"`
}

// Secret is a secret as an answer gives it: the value is never returned, Value is always Redacted.
type Secret struct {
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"`
	Value string   `json:"value"`
}

// SecretList is the body of GET .../secrets: the caller's secrets, ordered by name.
type SecretList struct {
	Secrets []Secret `json:"secrets"`
}

// SecretBinding binds a placeholder the Machine sends to one of its caller's secrets by name: the
// egress gateway puts the secret's value in place of the placeholder (ADR 0081 items 6 and 7).
type SecretBinding struct {
	Placeholder string `json:"placeholder"`
	Secret      string `json:"secret"`
}

// The bounds of a secret and of a Machine's use of the gateway.
const (
	// MaxSecretBytes is the most bytes a secret's value holds, its UTF-8 bytes and not its
	// characters: it goes into a request header.
	MaxSecretBytes = 8192
	// MaxGatewayHosts is the most hosts a secret, or a Machine's gatewayHosts, names.
	MaxGatewayHosts = 256
	// MaxSecretBindings is the most placeholders a Machine binds.
	MaxSecretBindings = 64
	// MaxPlaceholder is the longest a placeholder may be.
	MaxPlaceholder = 256
)

// Answer is the secret name with hosts as an answer gives it, its value Redacted.
func (r SecretRequest) Answer(name string) Secret {
	return Secret{Name: name, Hosts: slices.Clone(r.Hosts), Value: Redacted}
}

// Check refuses, with a FieldError, a secret a PUT cannot take: an empty value, one above
// MaxSecretBytes, counted in bytes, one that is not UTF-8 or holds U+FFFD, and one holding a
// control character other than a tab, which a header value cannot carry; and hosts that are not 1
// to MaxGatewayHosts distinct gateway hosts. A JSON decoder puts U+FFFD in place of a byte that is
// not UTF-8, and of an escaped lone surrogate, without an error, so refusing U+FFFD keeps a value
// from being stored other than as it was sent. No refusal quotes the value.
func (r SecretRequest) Check() error {
	switch {
	case r.Value == "":
		return invalid("value", "is empty")
	case len(r.Value) > MaxSecretBytes:
		return invalid("value", "is above %d bytes", MaxSecretBytes)
	case !utf8.ValidString(r.Value) || strings.ContainsRune(r.Value, utf8.RuneError):
		return invalid("value", "is not UTF-8, or holds U+FFFD, which a JSON decoder puts in place of a byte that is not UTF-8")
	case strings.ContainsFunc(r.Value, func(c rune) bool { return c != '\t' && (c < 0x20 || c == 0x7f) }):
		return invalid("value", "holds a control character other than a tab")
	case len(r.Hosts) == 0:
		return invalid("hosts", "is empty: a secret is put in a request to the hosts it names only")
	}
	return checkHosts("hosts", r.Hosts)
}

// checkHosts refuses a list of gateway hosts above MaxGatewayHosts, a host CheckGatewayHost
// refuses, or one named twice.
func checkHosts(field string, hosts []string) error {
	if len(hosts) > MaxGatewayHosts {
		return invalid(field, "holds more than %d hosts", MaxGatewayHosts)
	}
	for i, h := range hosts {
		if err := CheckGatewayHost(h); err != nil {
			return invalid(fmt.Sprintf("%s[%d]", field, i), "%v", err)
		}
		if slices.Contains(hosts[:i], h) {
			return invalid(fmt.Sprintf("%s[%d]", field, i), "names %q twice", h)
		}
	}
	return nil
}

// CheckGatewayHost refuses a destination host the egress gateway does not take: a lowercase DNS
// name of 253 characters at most, its last label not all digits so that it is no address,
// optionally led by "*." (one or more labels) and followed by ":<port>", 1 to 65535 without a
// leading zero; 443 when absent (ADR 0081 item 3).
func CheckGatewayHost(h string) error {
	name, port, hasPort := strings.Cut(h, ":")
	if hasPort {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
			return fmt.Errorf("%w: %q has no port of 1 to 65535", ErrInvalid, h)
		}
	}
	name = strings.TrimPrefix(name, "*.")
	labels := strings.Split(name, ".")
	if len(name) > 253 || slices.ContainsFunc(labels, func(l string) bool { return CheckName(l) != nil }) {
		return fmt.Errorf("%w: %q is not a lowercase DNS name, optionally led by \"*.\"", ErrInvalid, h)
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return fmt.Errorf("%w: %q ends in a label of digits alone, as an address does", ErrInvalid, h)
	}
	return nil
}

// checkGateway refuses the gateway hosts and the secret bindings of a spec as CheckGatewayHost and
// the bounds above do, a binding to a secret whose name is not a name, an empty placeholder, one
// above MaxPlaceholder or with a character other than visible ASCII, and a placeholder that is or
// holds another, since the gateway replaces each exact occurrence of one.
func (s Spec) checkGateway() error {
	if err := checkHosts("spec.gatewayHosts", s.GatewayHosts); err != nil {
		return err
	}
	if len(s.SecretBindings) > MaxSecretBindings {
		return invalid("spec.secretBindings", "holds more than %d bindings", MaxSecretBindings)
	}
	for i, b := range s.SecretBindings {
		f := fmt.Sprintf("spec.secretBindings[%d]", i)
		switch {
		case b.Placeholder == "" || len(b.Placeholder) > MaxPlaceholder ||
			strings.ContainsFunc(b.Placeholder, func(c rune) bool { return c <= ' ' || c > '~' }):
			return invalid(f+".placeholder", "is not 1 to %d visible ASCII characters", MaxPlaceholder)
		case CheckName(b.Secret) != nil:
			return invalid(f+".secret", "is not a DNS label")
		}
		for _, o := range s.SecretBindings[:i] {
			if strings.Contains(o.Placeholder, b.Placeholder) || strings.Contains(b.Placeholder, o.Placeholder) {
				return invalid(f+".placeholder", "is or holds another binding's placeholder, or another holds it")
			}
		}
	}
	return nil
}

func secretPath(name string) string { return "secrets/" + url.PathEscape(name) }

// PutSecret sets the caller's secret name to r's value and hosts, replacing what it held: created
// is true when this call made it. The answer never holds the value.
func (c *Client) PutSecret(ctx context.Context, name string, r SecretRequest) (s Secret, created bool, err error) {
	status, err := c.call(ctx, http.MethodPut, secretPath(name), nil, r, &s)
	return s, status == http.StatusCreated, err
}

// Secret returns the caller's secret name without its value.
func (c *Client) Secret(ctx context.Context, name string) (Secret, error) {
	var s Secret
	_, err := c.call(ctx, http.MethodGet, secretPath(name), nil, nil, &s)
	return s, err
}

// Secrets lists the caller's secrets, ordered by name, without their values.
func (c *Client) Secrets(ctx context.Context) ([]Secret, error) {
	var l SecretList
	_, err := c.call(ctx, http.MethodGet, "secrets", nil, nil, &l)
	return l.Secrets, err
}

// DeleteSecret removes the caller's secret name. A Machine that binds it keeps the binding, and the
// gateway refuses a request that needs the secret (ADR 0081 item 9).
func (c *Client) DeleteSecret(ctx context.Context, name string) error {
	_, err := c.call(ctx, http.MethodDelete, secretPath(name), nil, nil, nil)
	return err
}
