// Package provider obtains the short-lived tokens the gateway puts in place of a placeholder for a
// secret whose provider issues one (ADR 0083 item 4): a GitHub App's installation token, or an
// access token an OAuth 2.0 refresh token obtains. The
// secret's value, the long-lived key, is used here to obtain a token and goes nowhere else.
package provider

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/garamsh/mvmd/lib/egressapi"
)

const (
	// RenewBefore is how long before its expiry a token is obtained again (#920's decision on its
	// plan's item 2): one token per secret, reused until then.
	RenewBefore = 5 * time.Minute
	// jwtLife is how long the JWT an App signs lasts; GitHub takes at most 10 minutes.
	jwtLife = 9 * time.Minute
	// jwtSkew backdates a JWT's issue time, as GitHub documents, for a clock that runs ahead.
	jwtSkew = 60 * time.Second
	// maxAnswer bounds the token endpoint's answer the gateway reads.
	maxAnswer = 64 << 10
)

// Error is why a token could not be obtained. It never holds the key, the JWT or a token, so a
// refusal and its record can carry it.
type Error struct{ Reason string }

func (e *Error) Error() string { return e.Reason }

// Tokens obtains installation tokens with the client, whose transport reaches only what the
// gateway's checks admit over TLS it verified, and keeps one per secret.
type Tokens struct {
	client *http.Client
	mu     sync.Mutex
	slots  map[egressapi.SecretRef]*slot
}

// slot is one secret's token. mu is held while it is obtained, so concurrent requests for the
// secret wait for one answer instead of each asking.
type slot struct {
	mu sync.Mutex
	// source identifies the provider's settings the token was obtained with, and origin the value
	// the table gave, so a changed setting or value discards what descends from the old ones.
	source, origin [sha256.Size]byte
	token          string
	expires        time.Time
	// rotated is the refresh token an OAuth provider's answer replaced the secret's value with.
	rotated string
}

// NewTokens returns Tokens that obtain tokens with client.
func NewTokens(client *http.Client) *Tokens {
	return &Tokens{client: client, slots: map[egressapi.SecretRef]*slot{}}
}

// Token returns the token to put in for b, a ProviderGitHubApp or ProviderOAuthRefresh secret, at
// now: the one it holds for b while it is more than RenewBefore from its expiry and was obtained
// with b's settings and value, else a new one. The error is an *Error.
func (t *Tokens) Token(ctx context.Context, b egressapi.Bound, now time.Time) (string, error) {
	if b.GitHubApp == nil && b.OAuth == nil {
		return "", &Error{"the secret's provider issues no token"}
	}
	t.mu.Lock()
	s := t.slots[b.Secret]
	if s == nil {
		s = &slot{}
		t.slots[b.Secret] = s
	}
	t.mu.Unlock()

	src, origin := source(b), sha256.Sum256([]byte(b.Value))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.source != src || s.origin != origin {
		s.source, s.origin, s.token, s.expires, s.rotated = src, origin, "", time.Time{}, ""
	}
	if s.token != "" && now.Before(s.expires.Add(-RenewBefore)) {
		return s.token, nil
	}
	if b.OAuth != nil {
		return t.refresh(ctx, s, b, now)
	}
	token, expires, err := t.obtain(ctx, *b.GitHubApp, string(b.Value), now)
	if err != nil {
		return "", err
	}
	s.token, s.expires = token, expires
	return token, nil
}

// Forget drops the tokens of every secret keep does not hold, so a secret a table no longer names
// leaves no token behind.
func (t *Tokens) Forget(keep func(egressapi.SecretRef) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for ref := range t.slots {
		if !keep(ref) {
			delete(t.slots, ref)
		}
	}
}

// source identifies the settings a token was obtained with, so a changed App, API, endpoint or
// client obtains a new one. The value is not in it: slot.origin holds that.
func source(b egressapi.Bound) [sha256.Size]byte {
	if o := b.OAuth; o != nil {
		return sha256.Sum256([]byte(fmt.Sprintf("oauth\x00%s\x00%s\x00%s\x00%s\x00%s", o.TokenURL, o.ClientID, o.ClientAuth, string(o.ClientSecret), o.Scope)))
	}
	a := b.GitHubApp
	return sha256.Sum256([]byte(fmt.Sprintf("github\x00%d\x00%d\x00%s", a.AppID, a.InstallationID, a.API)))
}

// tokenAnswer is the part of GitHub's answer to an access token request the gateway reads.
type tokenAnswer struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// obtain asks app's API for an installation token with a JWT key signs, and returns the token and
// its expiry.
func (t *Tokens) obtain(ctx context.Context, app egressapi.GitHubApp, key string, now time.Time) (string, time.Time, error) {
	k, err := parseKey(key)
	if err != nil {
		return "", time.Time{}, err
	}
	jwt, err := AppJWT(k, app.AppID, now)
	if err != nil {
		return "", time.Time{}, &Error{"the App's JWT could not be signed"}
	}
	url := app.API + "/app/installations/" + strconv.FormatInt(app.InstallationID, 10) + "/access_tokens"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return "", time.Time{}, &Error{"the App's API URL is not one the gateway can ask"}
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := t.client.Do(req)
	if err != nil {
		return "", time.Time{}, &Error{"the provider could not be reached: " + reachError(err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		return "", time.Time{}, &Error{"the provider answered " + strconv.Itoa(resp.StatusCode)}
	}
	var a tokenAnswer
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&a); err != nil {
		return "", time.Time{}, &Error{"the provider's answer is not a token"}
	}
	if a.Token == "" || strings.ContainsFunc(a.Token, func(c rune) bool { return c <= ' ' || c > '~' }) || a.ExpiresAt.IsZero() {
		return "", time.Time{}, &Error{"the provider's answer is not a token"}
	}
	return a.Token, a.ExpiresAt, nil
}

// reachError returns what of a failed request to the provider may be recorded: the reason the
// gateway's own dialer gave, which names no secret, that the provider's certificate did not
// verify, or that the connection failed.
func reachError(err error) string {
	if d, ok := errors.AsType[*DialError](err); ok {
		return d.Reason
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return "its certificate did not verify"
	}
	return "the connection failed"
}

// DialError is a dial the gateway's checks refused, with their reason; a transport that dials
// through the gateway's checks returns it.
type DialError struct{ Reason string }

func (e *DialError) Error() string { return e.Reason }

// parseKey returns the RSA private key in the PEM of a GitHub App's key, PKCS #1 as GitHub issues
// it or PKCS #8.
func parseKey(p string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(p))
	if block == nil {
		return nil, &Error{"the App's key is not in PEM"}
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, &Error{"the App's key is not an RSA private key"}
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, &Error{"the App's key is not an RSA private key"}
	}
	return rk, nil
}

// AppJWT returns the JWT a GitHub App authenticates as itself with: RS256, issued by appID,
// issued 60 seconds before now and expiring 9 minutes after it, as GitHub documents.
func AppJWT(key *rsa.PrivateKey, appID int64, now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(struct {
		IssuedAt  int64  `json:"iat"`
		ExpiresAt int64  `json:"exp"`
		Issuer    string `json:"iss"`
	}{now.Add(-jwtSkew).Unix(), now.Add(jwtLife).Unix(), strconv.FormatInt(appID, 10)})
	if err != nil {
		return "", err
	}
	signed := header + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signed + "." + enc.EncodeToString(sig), nil
}
