package provider_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/egress/internal/provider"
	"github.com/garamsh/mvmd/lib/egressapi"
)

// oauthEndpoint is a fake token endpoint over TLS. It records each request it gets, and answers
// with answer, which names the access token and rotated refresh token to give, or with status.
type oauthEndpoint struct {
	srv *httptest.Server

	mu        sync.Mutex
	calls     []oauthCall
	status    int
	body      string
	expiresIn any
	rotate    bool
	delay     time.Duration
}

type oauthCall struct {
	Basic string
	Form  url.Values
}

func newOAuthEndpoint(t *testing.T) *oauthEndpoint {
	e := &oauthEndpoint{expiresIn: 3600}
	e.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		e.mu.Lock()
		delay := e.delay
		e.mu.Unlock()
		time.Sleep(delay)
		e.mu.Lock()
		defer e.mu.Unlock()
		c := oauthCall{Form: r.PostForm}
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Basic ") {
			c.Basic = strings.TrimPrefix(h, "Basic ")
		}
		e.calls = append(e.calls, c)
		w.Header().Set("Content-Type", "application/json")
		if e.status != 0 {
			w.WriteHeader(e.status)
			_, _ = w.Write([]byte(e.body))
			return
		}
		answer := map[string]any{"access_token": fmt.Sprintf("access%d", len(e.calls)), "token_type": "Bearer"}
		if e.expiresIn != nil {
			answer["expires_in"] = e.expiresIn
		}
		if e.rotate {
			answer["refresh_token"] = fmt.Sprintf("rotated%d", len(e.calls))
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *oauthEndpoint) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.calls)
}

func (e *oauthEndpoint) call(i int) oauthCall {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls[i]
}

func oauthBound(e *oauthEndpoint, auth, refresh string) egressapi.Bound {
	o := &egressapi.OAuthRefresh{TokenURL: e.srv.URL + "/token", ClientID: "client id", ClientAuth: auth}
	if auth != egressapi.ClientAuthNone {
		o.ClientSecret = "client:secret+"
	}
	return egressapi.Bound{Secret: egressapi.SecretRef{Caller: "alice", Name: "drive"}, Value: egressapi.Value(refresh), OAuth: o}
}

func TestTokens_SendsTheRefreshGrantWithEachClientAuthentication(t *testing.T) {
	basic := base64.StdEncoding.EncodeToString([]byte("client+id:client%3Asecret%2B"))
	tests := []struct {
		auth  string
		basic string
		form  url.Values
	}{
		{egressapi.ClientAuthBasic, basic, url.Values{}},
		{egressapi.ClientAuthPost, "", url.Values{"client_id": {"client id"}, "client_secret": {"client:secret+"}}},
		{egressapi.ClientAuthNone, "", url.Values{"client_id": {"client id"}}},
	}
	for _, tt := range tests {
		t.Run(tt.auth, func(t *testing.T) {
			e := newOAuthEndpoint(t)
			tokens := provider.NewTokens(e.srv.Client())
			b := oauthBound(e, tt.auth, "refresh-1")
			b.OAuth.Scope = "read write"

			tok, err := tokens.Token(context.Background(), b, base)
			require.NoError(t, err)
			assert.Equal(t, "access1", tok)
			c := e.call(0)
			assert.Equal(t, tt.basic, c.Basic)
			want := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"refresh-1"}, "scope": {"read write"}}
			for k, v := range tt.form {
				want[k] = v
			}
			assert.Equal(t, want, c.Form)
		})
	}
}

func TestTokens_ReusesAnAccessTokenUntilFiveMinutesBeforeItsExpiry(t *testing.T) {
	e := newOAuthEndpoint(t)
	tokens := provider.NewTokens(e.srv.Client())
	b := oauthBound(e, egressapi.ClientAuthBasic, "refresh-1")

	tok, err := tokens.Token(context.Background(), b, base)
	require.NoError(t, err)
	assert.Equal(t, "access1", tok)
	tok, err = tokens.Token(context.Background(), b, base.Add(55*time.Minute-time.Second))
	require.NoError(t, err)
	assert.Equal(t, "access1", tok)
	assert.Equal(t, 1, e.count())
	tok, err = tokens.Token(context.Background(), b, base.Add(55*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, "access2", tok, "obtained again at five minutes before the expiry")
	assert.Equal(t, 2, e.count())
}

func TestTokens_DoesNotKeepATokenWhoseExpiryItDoesNotKnow(t *testing.T) {
	for _, expiresIn := range []any{nil, 0, -5} {
		e := newOAuthEndpoint(t)
		e.expiresIn = expiresIn
		tokens := provider.NewTokens(e.srv.Client())
		b := oauthBound(e, egressapi.ClientAuthNone, "refresh-1")
		for i := range 2 {
			tok, err := tokens.Token(context.Background(), b, base)
			require.NoError(t, err)
			assert.Equal(t, fmt.Sprintf("access%d", i+1), tok, "expires_in %v: a new token for each request", expiresIn)
		}
	}
}

func TestTokens_UsesARotatedRefreshTokenAndKeepsItWhileTheValueIsUnchanged(t *testing.T) {
	e := newOAuthEndpoint(t)
	e.rotate = true
	e.expiresIn = nil
	tokens := provider.NewTokens(e.srv.Client())
	b := oauthBound(e, egressapi.ClientAuthBasic, "refresh-1")
	ctx := context.Background()

	_, err := tokens.Token(ctx, b, base)
	require.NoError(t, err)
	_, err = tokens.Token(ctx, b, base)
	require.NoError(t, err)
	assert.Equal(t, "refresh-1", e.call(0).Form.Get("refresh_token"))
	assert.Equal(t, "rotated1", e.call(1).Form.Get("refresh_token"), "the rotated token replaces the one held")

	// The table is given again with the value as before: the gateway keeps the rotated token.
	tokens.Forget(func(egressapi.SecretRef) bool { return true })
	_, err = tokens.Token(ctx, oauthBound(e, egressapi.ClientAuthBasic, "refresh-1"), base)
	require.NoError(t, err)
	assert.Equal(t, "rotated2", e.call(2).Form.Get("refresh_token"))

	// The caller put a new refresh token: it replaces the rotated one.
	_, err = tokens.Token(ctx, oauthBound(e, egressapi.ClientAuthBasic, "refresh-2"), base)
	require.NoError(t, err)
	assert.Equal(t, "refresh-2", e.call(3).Form.Get("refresh_token"))

	// A secret a table no longer names leaves nothing behind.
	tokens.Forget(func(egressapi.SecretRef) bool { return false })
	_, err = tokens.Token(ctx, oauthBound(e, egressapi.ClientAuthBasic, "refresh-2"), base)
	require.NoError(t, err)
	assert.Equal(t, "refresh-2", e.call(4).Form.Get("refresh_token"))
}

func TestTokens_AChangedClientObtainsANewTokenWithTheValue(t *testing.T) {
	e := newOAuthEndpoint(t)
	e.rotate = true
	tokens := provider.NewTokens(e.srv.Client())
	b := oauthBound(e, egressapi.ClientAuthBasic, "refresh-1")
	_, err := tokens.Token(context.Background(), b, base)
	require.NoError(t, err)

	b.OAuth.ClientSecret = "another"
	tok, err := tokens.Token(context.Background(), b, base)
	require.NoError(t, err)
	assert.Equal(t, "access2", tok)
	assert.Equal(t, "refresh-1", e.call(1).Form.Get("refresh_token"), "the token rotated for the old client is not sent")
}

func TestTokens_ConcurrentRequestsForOneSecretMakeOneCall(t *testing.T) {
	e := newOAuthEndpoint(t)
	e.delay = 100 * time.Millisecond
	tokens := provider.NewTokens(e.srv.Client())
	b := oauthBound(e, egressapi.ClientAuthPost, "refresh-1")

	var wg sync.WaitGroup
	got := make([]string, 8)
	for i := range got {
		wg.Go(func() {
			tok, err := tokens.Token(context.Background(), b, base)
			assert.NoError(t, err)
			got[i] = tok
		})
	}
	wg.Wait()
	assert.Equal(t, 1, e.count())
	for _, g := range got {
		assert.Equal(t, "access1", g)
	}
}

func TestTokens_RefusesWithTheStatusAndTheOAuthErrorCodeAndNothingMore(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		reason string
	}{
		{"invalid_grant", 400, `{"error":"invalid_grant","error_description":"the refresh token SECRETDESC is revoked"}`, "the provider answered 400 (invalid_grant)"},
		{"no code", 500, `oops SECRETDESC`, "the provider answered 500"},
		{"a code that is no code", 401, `{"error":"bad code SECRETDESC"}`, "the provider answered 401"},
		{"a redirect", 302, ``, "the provider answered 302"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newOAuthEndpoint(t)
			e.status, e.body = tt.status, tt.body
			c := e.srv.Client()
			c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			tokens := provider.NewTokens(c)
			_, err := tokens.Token(context.Background(), oauthBound(e, egressapi.ClientAuthBasic, "refresh-1"), base)
			var pe *provider.Error
			require.ErrorAs(t, err, &pe)
			assert.Equal(t, tt.reason, pe.Reason)
			assert.NotContains(t, pe.Reason, "SECRETDESC")
		})
	}
}

func TestTokens_RefusesAnAnswerThatIsNoToken(t *testing.T) {
	for _, body := range []string{`not json`, `{}`, `{"access_token":"has space"}`, `{"access_token":"a","refresh_token":"b\nc"}`} {
		e := newOAuthEndpoint(t)
		e.status, e.body = 200, body
		tokens := provider.NewTokens(e.srv.Client())
		_, err := tokens.Token(context.Background(), oauthBound(e, egressapi.ClientAuthNone, "refresh-1"), base)
		var pe *provider.Error
		require.ErrorAs(t, err, &pe, body)
		assert.Equal(t, "the provider's answer is not a token", pe.Reason, body)
	}
}
