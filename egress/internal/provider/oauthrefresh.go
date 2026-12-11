package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/garamsh/mvmd/lib/egressapi"
)

// refresh obtains an access token for b, a ProviderOAuthRefresh secret, with the refresh token s
// holds: the one an earlier answer rotated the secret's value to, else the value (RFC 6749 §6). It
// keeps the token in s for as long as the answer's expires_in lets it be reused, and the rotated
// refresh token when the answer carries one. s's mutex is held by the caller.
func (t *Tokens) refresh(ctx context.Context, s *slot, b egressapi.Bound, now time.Time) (string, error) {
	o := b.OAuth
	refreshToken := s.rotated
	if refreshToken == "" {
		refreshToken = string(b.Value)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	if o.Scope != "" {
		form.Set("scope", o.Scope)
	}
	switch o.ClientAuth {
	case egressapi.ClientAuthPost:
		form.Set("client_id", o.ClientID)
		form.Set("client_secret", string(o.ClientSecret))
	case egressapi.ClientAuthNone:
		form.Set("client_id", o.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", &Error{"the token endpoint's URL is not one the gateway can ask"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if o.ClientAuth == egressapi.ClientAuthBasic {
		// RFC 6749 §2.3.1: the ID and the secret are form-urlencoded before the Basic encoding.
		req.SetBasicAuth(url.QueryEscape(o.ClientID), url.QueryEscape(string(o.ClientSecret)))
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return "", &Error{"the provider could not be reached: " + reachError(err)}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return "", &Error{"the provider's answer could not be read"}
	}
	if resp.StatusCode != http.StatusOK {
		reason := "the provider answered " + strconv.Itoa(resp.StatusCode)
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && oauthErrorCode(e.Error) {
			reason += " (" + e.Error + ")"
		}
		return "", &Error{reason}
	}
	var a struct {
		AccessToken  string      `json:"access_token"`
		ExpiresIn    json.Number `json:"expires_in"`
		RefreshToken string      `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &a); err != nil || !headerSafe(a.AccessToken) || (a.RefreshToken != "" && !headerSafe(a.RefreshToken)) {
		return "", &Error{"the provider's answer is not a token"}
	}
	// A rotated refresh token replaces the one held, and only in memory (RFC 6749 §6).
	if a.RefreshToken != "" {
		s.rotated = a.RefreshToken
	}
	s.token, s.expires = "", time.Time{}
	if secs, err := a.ExpiresIn.Int64(); err == nil && secs > 0 {
		s.token, s.expires = a.AccessToken, now.Add(time.Duration(min(secs, 1<<31))*time.Second)
	}
	return a.AccessToken, nil
}

// headerSafe reports whether v is a non-empty run of visible ASCII, as a token must be to go in a
// header value.
func headerSafe(v string) bool {
	return v != "" && !strings.ContainsFunc(v, func(c rune) bool { return c <= ' ' || c > '~' })
}

// oauthErrorCode reports whether c is an error code RFC 6749 §5.2 allows and short enough to
// record: the answer's `error_description` is never read.
func oauthErrorCode(c string) bool {
	if c == "" || len(c) > 64 {
		return false
	}
	return !strings.ContainsFunc(c, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
	})
}
