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

// SecretRequest is the body of PUT .../secrets/{name}: the value, the destination hosts the egress
// gateway may put it in a request to (ADR 0081 item 6), whether it may also be put in a request's
// body and in its URL query, both off when absent (ADR 0083 item 5), and the provider that says what
// is put in (ADR 0083 item 4): fixed when absent, the value as it is; GitHubApp, an installation
// token of the App, the value being the App's private key; OAuthRefresh, an access token, the value
// being the refresh token. A PUT replaces all of it.
type SecretRequest struct {
	Value        string        `json:"value"`
	Hosts        []string      `json:"hosts"`
	Body         bool          `json:"body,omitempty"`
	Query        bool          `json:"query,omitempty"`
	Provider     string        `json:"provider,omitempty"`
	GitHubApp    *GitHubApp    `json:"githubApp,omitempty"`
	OAuthRefresh *OAuthRefresh `json:"oauthRefresh,omitempty"`
}

// The providers of a secret.
const (
	// ProviderFixed puts the value in as it is. An absent provider is this one.
	ProviderFixed = "fixed"
	// ProviderGitHubApp puts in an installation token of the App GitHubApp names.
	ProviderGitHubApp = "githubApp"
	// ProviderOAuthRefresh puts in an access token the refresh token the value is obtains.
	ProviderOAuthRefresh = "oauthRefresh"
)

// The client authentications of an OAuthRefresh (RFC 6749 §2.3.1).
const (
	ClientAuthBasic = "client_secret_basic"
	ClientAuthPost  = "client_secret_post"
	ClientAuthNone  = "none"
)

// MaxScope is the longest an OAuthRefresh's scope may be.
const MaxScope = 1024

// GitHubApp is the App and the installation a ProviderGitHubApp secret obtains tokens for, and the
// base URL of the GitHub API that issues them, https://api.github.com when absent.
type GitHubApp struct {
	AppID          int64  `json:"appId"`
	InstallationID int64  `json:"installationId"`
	API            string `json:"api,omitempty"`
}

// OAuthRefresh is what a ProviderOAuthRefresh secret obtains an access token with (RFC 6749 §6):
// the token endpoint, an https URL; the client's ID; how the client authenticates, always stated;
// the client's secret, required by client_secret_basic and client_secret_post and refused with none,
// never answered; and an optional scope.
type OAuthRefresh struct {
	TokenURL     string `json:"tokenUrl"`
	ClientID     string `json:"clientId"`
	ClientAuth   string `json:"clientAuth"`
	ClientSecret string `json:"clientSecret,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// Secret is a secret as an answer gives it: the value is never returned, Value is always Redacted,
// and so is an OAuthRefresh's ClientSecret when it has one. Provider is always stated.
type Secret struct {
	Name         string        `json:"name"`
	Hosts        []string      `json:"hosts"`
	Value        string        `json:"value"`
	Body         bool          `json:"body"`
	Query        bool          `json:"query"`
	Provider     string        `json:"provider"`
	GitHubApp    *GitHubApp    `json:"githubApp,omitempty"`
	OAuthRefresh *OAuthRefresh `json:"oauthRefresh,omitempty"`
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

// Clone returns r with no memory shared with it.
func (r SecretRequest) Clone() SecretRequest {
	r.Hosts = slices.Clone(r.Hosts)
	if r.GitHubApp != nil {
		a := *r.GitHubApp
		r.GitHubApp = &a
	}
	if r.OAuthRefresh != nil {
		o := *r.OAuthRefresh
		r.OAuthRefresh = &o
	}
	return r
}

// Answer is the secret name as an answer gives it: everything r holds but its value, which is
// Redacted, and its client secret, which is too.
func (r SecretRequest) Answer(name string) Secret {
	r = r.Clone()
	if r.OAuthRefresh != nil && r.OAuthRefresh.ClientSecret != "" {
		r.OAuthRefresh.ClientSecret = Redacted
	}
	p := r.Provider
	if p == "" {
		p = ProviderFixed
	}
	return Secret{Name: name, Hosts: r.Hosts, Value: Redacted, Body: r.Body, Query: r.Query, Provider: p,
		GitHubApp: r.GitHubApp, OAuthRefresh: r.OAuthRefresh}
}

// Check refuses, with a FieldError, a secret a PUT cannot take: an empty value, one above
// MaxSecretBytes, counted in bytes, one that is not UTF-8 or holds U+FFFD, and one holding a
// control character, which a header value cannot carry, other than a tab, and for a GitHub App's
// key, which is PEM, the line breaks PEM has (CR and LF); hosts that are not 1 to MaxGatewayHosts
// distinct gateway hosts; a provider that is none of the three, or whose fields are absent, are
// another provider's, or are not what checkGitHubApp and checkOAuthRefresh take. A JSON decoder puts
// U+FFFD in place of a byte that is not UTF-8, and of an escaped lone surrogate, without an error,
// so refusing U+FFFD keeps a value from being stored other than as it was sent. No refusal quotes
// the value or the client secret.
func (r SecretRequest) Check() error {
	switch r.Provider {
	case "", ProviderFixed, ProviderGitHubApp, ProviderOAuthRefresh:
	default:
		return invalid("provider", "is none of %s, %s and %s", ProviderFixed, ProviderGitHubApp, ProviderOAuthRefresh)
	}
	breaks := r.Provider == ProviderGitHubApp
	switch {
	case r.Value == "":
		return invalid("value", "is empty")
	case len(r.Value) > MaxSecretBytes:
		return invalid("value", "is above %d bytes", MaxSecretBytes)
	case !utf8.ValidString(r.Value) || strings.ContainsRune(r.Value, utf8.RuneError):
		return invalid("value", "is not UTF-8, or holds U+FFFD, which a JSON decoder puts in place of a byte that is not UTF-8")
	case strings.ContainsFunc(r.Value, func(c rune) bool {
		return c != '\t' && (c < 0x20 || c == 0x7f) && !(breaks && (c == '\n' || c == '\r'))
	}):
		return invalid("value", "holds a control character other than a tab, and for a %s secret a line break", ProviderGitHubApp)
	case len(r.Hosts) == 0:
		return invalid("hosts", "is empty: a secret is put in a request to the hosts it names only")
	}
	if err := checkHosts("hosts", r.Hosts); err != nil {
		return err
	}
	if r.Provider != ProviderGitHubApp && r.GitHubApp != nil {
		return invalid("githubApp", "is given for a secret whose provider is not %s", ProviderGitHubApp)
	}
	if r.Provider != ProviderOAuthRefresh && r.OAuthRefresh != nil {
		return invalid("oauthRefresh", "is given for a secret whose provider is not %s", ProviderOAuthRefresh)
	}
	switch r.Provider {
	case ProviderGitHubApp:
		return checkGitHubApp(r.GitHubApp)
	case ProviderOAuthRefresh:
		return checkOAuthRefresh(r.OAuthRefresh)
	}
	return nil
}

// checkHTTPS refuses a URL that is not https with a host and no user, query or fragment.
func checkHTTPS(field, v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || len(v) > 2048 {
		return invalid(field, "is not an https URL of at most 2048 bytes with a host and no user, query or fragment")
	}
	return nil
}

func checkGitHubApp(a *GitHubApp) error {
	switch {
	case a == nil:
		return invalid("githubApp", "is absent: a %s secret names its App", ProviderGitHubApp)
	case a.AppID <= 0:
		return invalid("githubApp.appId", "is not positive")
	case a.InstallationID <= 0:
		return invalid("githubApp.installationId", "is not positive")
	case a.API == "":
		return nil
	}
	return checkHTTPS("githubApp.api", a.API)
}

func checkOAuthRefresh(o *OAuthRefresh) error {
	if o == nil {
		return invalid("oauthRefresh", "is absent: a %s secret names its token endpoint and client", ProviderOAuthRefresh)
	}
	if err := checkHTTPS("oauthRefresh.tokenUrl", o.TokenURL); err != nil {
		return err
	}
	switch {
	case o.ClientID == "" || len(o.ClientID) > MaxPlaceholder || strings.ContainsFunc(o.ClientID, func(c rune) bool { return c <= ' ' || c > '~' }):
		return invalid("oauthRefresh.clientId", "is not 1 to %d visible ASCII characters", MaxPlaceholder)
	case o.ClientAuth != ClientAuthBasic && o.ClientAuth != ClientAuthPost && o.ClientAuth != ClientAuthNone:
		return invalid("oauthRefresh.clientAuth", "is none of %s, %s and %s", ClientAuthBasic, ClientAuthPost, ClientAuthNone)
	case o.ClientAuth == ClientAuthNone && o.ClientSecret != "":
		return invalid("oauthRefresh.clientSecret", "is given for a public client, whose clientAuth is %s", ClientAuthNone)
	case o.ClientAuth != ClientAuthNone && o.ClientSecret == "":
		return invalid("oauthRefresh.clientSecret", "is empty: clientAuth %s needs one", o.ClientAuth)
	case len(o.ClientSecret) > MaxSecretBytes || !utf8.ValidString(o.ClientSecret) || strings.ContainsRune(o.ClientSecret, utf8.RuneError) ||
		strings.ContainsFunc(o.ClientSecret, func(c rune) bool { return c < 0x20 || c == 0x7f }):
		return invalid("oauthRefresh.clientSecret", "is above %d bytes, is not UTF-8, or holds a control character", MaxSecretBytes)
	case len(o.Scope) > MaxScope || strings.ContainsFunc(o.Scope, func(c rune) bool { return c < ' ' || c > '~' || c == '"' || c == '\\' }):
		return invalid("oauthRefresh.scope", "is above %d bytes or holds a character RFC 6749 §3.3 does not allow", MaxScope)
	}
	return nil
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

// PutSecret sets the caller's secret name to r, replacing what it held: created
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
