package egressapi

import (
	"errors"
	"fmt"
	"net/url"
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
//
// Its provider says what is put in (ADR 0083 item 4): ProviderFixed, the default, puts the value in
// as it is; ProviderGitHubApp puts in an installation token of the GitHub App GitHubApp names, which
// the gateway obtains with the value, the App's private key in PEM, which it puts in nowhere;
// ProviderOAuthRefresh puts in an access token the gateway obtains with the value, a refresh token,
// from the token endpoint OAuth names.
type Secret struct {
	SecretRef
	Hosts     []string   `json:"hosts"`
	Value     Value      `json:"value,omitempty"`
	Body      bool       `json:"body,omitempty"`
	Query     bool       `json:"query,omitempty"`
	Provider  string     `json:"provider,omitempty"`
	GitHubApp *GitHubApp `json:"githubApp,omitempty"`
	// OAuth is the OAuth 2.0 client and token endpoint of a ProviderOAuthRefresh secret, whose
	// value is the refresh token.
	OAuth *OAuthRefresh `json:"oauthRefresh,omitempty"`
}

// The providers of a secret.
const (
	// ProviderFixed puts the secret's value in as it is. An empty provider is this one.
	ProviderFixed = "fixed"
	// ProviderGitHubApp puts in an installation token of a GitHub App.
	ProviderGitHubApp = "githubApp"
	// ProviderOAuthRefresh puts in an access token obtained with the secret's value, an OAuth 2.0
	// refresh token.
	ProviderOAuthRefresh = "oauthRefresh"
)

// The client authentications of an OAuthRefresh (RFC 6749 §2.3.1).
const (
	// ClientAuthBasic sends the client's ID and secret in an HTTP Basic Authorization header.
	ClientAuthBasic = "client_secret_basic"
	// ClientAuthPost sends them in the request's form body.
	ClientAuthPost = "client_secret_post"
	// ClientAuthNone sends the ID alone: a public client, which has no secret.
	ClientAuthNone = "none"
)

// MaxScope is the longest an OAuthRefresh's scope may be.
const MaxScope = 1024

// OAuthRefresh is what a ProviderOAuthRefresh secret obtains an access token with (ADR 0083 item
// 4, RFC 6749 §6): the token endpoint, an https URL; the client's ID; how the client authenticates,
// one of ClientAuthBasic, ClientAuthPost and ClientAuthNone, which is stated and never assumed; the
// client's secret, held as a secret's value is, for the first two and absent for the third; and an
// optional scope to ask for.
type OAuthRefresh struct {
	TokenURL     string `json:"tokenUrl"`
	ClientID     string `json:"clientId"`
	ClientAuth   string `json:"clientAuth"`
	ClientSecret Value  `json:"clientSecret,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// DefaultGitHubAPI is the API a GitHubApp that names none obtains its tokens from.
const DefaultGitHubAPI = "https://api.github.com"

// GitHubApp is the App and the installation a ProviderGitHubApp secret obtains tokens for, and the
// base URL of the GitHub API that issues them, DefaultGitHubAPI when empty (GitHub Enterprise
// Server's is https://<host>/api/v3).
type GitHubApp struct {
	AppID          int64  `json:"appId"`
	InstallationID int64  `json:"installationId"`
	API            string `json:"api,omitempty"`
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
	// GitHubApp is the App a ProviderGitHubApp secret obtains its tokens for, its API given, and
	// nil for a fixed secret.
	GitHubApp *GitHubApp
	// OAuth is the client of a ProviderOAuthRefresh secret, and nil for any other.
	OAuth *OAuthRefresh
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
// MaxHosts destinations, one whose value is longer than MaxValue, and one whose provider
// checkProvider refuses.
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
		}
		app, oauth, err := checkProvider(s)
		if err != nil {
			return nil, fmt.Errorf("secrets[%d]: %w", i, err)
		}
		ds := make([]Destination, 0, len(s.Hosts))
		for j, h := range s.Hosts {
			d, err := ParseDestination(h)
			if err != nil {
				return nil, fmt.Errorf("secrets[%d].hosts[%d]: %w", i, j, err)
			}
			ds = append(ds, d)
		}
		byRef[s.SecretRef] = Bound{Secret: s.SecretRef, Hosts: ds, Value: s.Value, Body: s.Body, Query: s.Query, GitHubApp: app, OAuth: oauth}
	}
	return byRef, nil
}

// checkProvider returns the GitHubApp of a ProviderGitHubApp secret, its API given, the OAuthRefresh
// of a ProviderOAuthRefresh one (checkOAuth), and nil for the rest. It refuses a provider it does not know; a fixed secret that names a GitHubApp, or
// whose value holds a control character, since the value goes in a header value, where a line
// break would start another header; and a GitHubApp secret that names no GitHubApp, an App or
// installation id that is not positive, or an API that is not an https URL with a host and no
// user, query or fragment. A GitHubApp's value, a key in PEM, is checked when it is used, so a
// key that does not parse refuses the requests that need it and not the whole table.
func checkProvider(s Secret) (*GitHubApp, *OAuthRefresh, error) {
	switch s.Provider {
	case "", ProviderFixed:
		switch {
		case s.GitHubApp != nil, s.OAuth != nil:
			return nil, nil, fmt.Errorf("a %s secret names a githubApp or an oauthRefresh", ProviderFixed)
		case strings.ContainsFunc(string(s.Value), func(c rune) bool { return c < ' ' && c != '\t' || c == 0x7f }):
			return nil, nil, errors.New("the value holds a control character")
		}
		return nil, nil, nil
	case ProviderGitHubApp:
		if s.OAuth != nil {
			return nil, nil, fmt.Errorf("a %s secret names an oauthRefresh", ProviderGitHubApp)
		}
		if s.GitHubApp == nil {
			return nil, nil, fmt.Errorf("a %s secret names no githubApp", ProviderGitHubApp)
		}
		app := *s.GitHubApp
		if app.AppID <= 0 || app.InstallationID <= 0 {
			return nil, nil, errors.New("the githubApp's appId or installationId is not positive")
		}
		if app.API == "" {
			app.API = DefaultGitHubAPI
		}
		u, err := url.Parse(app.API)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
			return nil, nil, errors.New("the githubApp's api is not an https URL with a host and no user, query or fragment")
		}
		app.API = strings.TrimSuffix(app.API, "/")
		return &app, nil, nil
	case ProviderOAuthRefresh:
		if s.GitHubApp != nil {
			return nil, nil, fmt.Errorf("a %s secret names a githubApp", ProviderOAuthRefresh)
		}
		o, err := checkOAuth(s.OAuth)
		return nil, o, err
	}
	return nil, nil, fmt.Errorf("the provider %q is none of %s, %s and %s", s.Provider, ProviderFixed, ProviderGitHubApp, ProviderOAuthRefresh)
}

// checkOAuth returns the OAuthRefresh o, or refuses a secret that names none, a token endpoint that
// is not an https URL with a host and no user, query or fragment, a client ID that is not 1 to
// MaxPlaceholder visible ASCII characters, a client authentication that is none of the three, a
// client secret that a client authenticating by secret lacks or a public client has, one that holds
// a control character, and a scope that is not visible ASCII words RFC 6749 §3.3 allows.
func checkOAuth(o *OAuthRefresh) (*OAuthRefresh, error) {
	if o == nil {
		return nil, fmt.Errorf("a %s secret names no oauthRefresh", ProviderOAuthRefresh)
	}
	c := *o
	u, err := url.Parse(c.TokenURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("the oauthRefresh's tokenUrl is not an https URL with a host and no user, query or fragment")
	}
	if c.ClientID == "" || len(c.ClientID) > MaxPlaceholder || strings.ContainsFunc(c.ClientID, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, fmt.Errorf("the oauthRefresh's clientId is not 1 to %d visible ASCII characters", MaxPlaceholder)
	}
	switch c.ClientAuth {
	case ClientAuthBasic, ClientAuthPost:
		if c.ClientSecret == "" {
			return nil, fmt.Errorf("the oauthRefresh's clientAuth %s needs a clientSecret", c.ClientAuth)
		}
	case ClientAuthNone:
		if c.ClientSecret != "" {
			return nil, fmt.Errorf("the oauthRefresh's clientAuth %s takes no clientSecret", ClientAuthNone)
		}
	default:
		return nil, fmt.Errorf("the oauthRefresh's clientAuth is none of %s, %s and %s", ClientAuthBasic, ClientAuthPost, ClientAuthNone)
	}
	if len(c.ClientSecret) > MaxValue || strings.ContainsFunc(string(c.ClientSecret), func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return nil, fmt.Errorf("the oauthRefresh's clientSecret is longer than %d bytes or holds a control character", MaxValue)
	}
	if len(c.Scope) > MaxScope || strings.ContainsFunc(c.Scope, func(r rune) bool { return r < ' ' || r > '~' || r == '"' || r == '\\' }) {
		return nil, fmt.Errorf("the oauthRefresh's scope is longer than %d bytes or holds a character RFC 6749 §3.3 does not allow", MaxScope)
	}
	return &c, nil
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
