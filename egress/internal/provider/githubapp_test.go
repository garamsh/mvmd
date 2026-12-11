package provider_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/egress/internal/provider"
	"github.com/garamsh/mvmd/lib/egressapi"
)

const (
	appID          = 1234
	installationID = 5678
)

var base = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func newKey(t *testing.T) (*rsa.PrivateKey, string) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

// verifyJWT checks jwt's RS256 signature with pub and returns its header and claims.
func verifyJWT(t *testing.T, jwt string, pub *rsa.PublicKey) (map[string]any, map[string]any) {
	parts := strings.Split(jwt, ".")
	require.Len(t, parts, 3)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	require.NoError(t, rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig), "the JWT verifies with the App's public key")
	var header, claims map[string]any
	for i, out := range []*map[string]any{&header, &claims} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, out))
	}
	return header, claims
}

func TestAppJWT_VerifiesWithTheAppsPublicKeyAndNamesTheApp(t *testing.T) {
	k, _ := newKey(t)
	jwt, err := provider.AppJWT(k, appID, base)
	require.NoError(t, err)
	header, claims := verifyJWT(t, jwt, &k.PublicKey)
	assert.Equal(t, "RS256", header["alg"])
	assert.Equal(t, "JWT", header["typ"])
	assert.Equal(t, "1234", claims["iss"])
	assert.EqualValues(t, base.Add(-time.Minute).Unix(), claims["iat"], "backdated a minute for clock drift")
	assert.EqualValues(t, base.Add(9*time.Minute).Unix(), claims["exp"], "inside GitHub's 10 minutes")

	other, _ := newKey(t)
	parts := strings.Split(jwt, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	assert.Error(t, rsa.VerifyPKCS1v15(&other.PublicKey, crypto.SHA256, sum[:], sig), "control: another key does not verify it")
}

// endpoint is a fake GitHub API: it answers each access token request with the next token,
// expiring an hour after base, or with status when it is set.
type endpoint struct {
	t   *testing.T
	pub *rsa.PublicKey
	srv *httptest.Server

	mu     sync.Mutex
	asked  int
	jwts   []string
	status int
}

func newEndpoint(t *testing.T, pub *rsa.PublicKey) *endpoint {
	e := &endpoint{t: t, pub: pub}
	e.srv = httptest.NewTLSServer(http.HandlerFunc(e.serve))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *endpoint) serve(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.asked++
	assert.Equal(e.t, http.MethodPost, r.Method)
	assert.Equal(e.t, fmt.Sprintf("/api/v3/app/installations/%d/access_tokens", installationID), r.URL.Path)
	assert.Equal(e.t, "application/vnd.github+json", r.Header.Get("Accept"))
	jwt, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	assert.True(e.t, ok)
	e.jwts = append(e.jwts, jwt)
	_, claims := verifyJWT(e.t, jwt, e.pub)
	assert.Equal(e.t, fmt.Sprint(appID), claims["iss"])
	if e.status != 0 {
		w.WriteHeader(e.status)
		_, _ = fmt.Fprintf(w, `{"message":"bad credentials for %s"}`, jwt)
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"token": fmt.Sprintf("ghs_token%d", e.asked), "expires_at": base.Add(time.Hour)})
}

func (e *endpoint) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.asked
}

func bound(e *endpoint, key string) egressapi.Bound {
	return egressapi.Bound{Placeholder: "GH_TOKEN", Secret: egressapi.SecretRef{Caller: "alice", Name: "app"}, Value: egressapi.Value(key),
		GitHubApp: &egressapi.GitHubApp{AppID: appID, InstallationID: installationID, API: e.srv.URL + "/api/v3"}}
}

func TestTokens_ReusesATokenUntilFiveMinutesBeforeItsExpiry(t *testing.T) {
	k, key := newKey(t)
	e := newEndpoint(t, &k.PublicKey)
	tokens := provider.NewTokens(e.srv.Client())
	b := bound(e, key)

	tok, err := tokens.Token(context.Background(), b, base)
	require.NoError(t, err)
	assert.Equal(t, "ghs_token1", tok)
	tok, err = tokens.Token(context.Background(), b, base.Add(55*time.Minute-time.Second))
	require.NoError(t, err)
	assert.Equal(t, "ghs_token1", tok, "reused until five minutes before its expiry")
	assert.Equal(t, 1, e.count())

	tok, err = tokens.Token(context.Background(), b, base.Add(55*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, "ghs_token2", tok, "obtained again at five minutes before its expiry")
	assert.Equal(t, 2, e.count())
}

func TestTokens_ObtainsANewTokenWhenTheKeyOrTheAppChanges(t *testing.T) {
	k, key := newKey(t)
	e := newEndpoint(t, &k.PublicKey)
	tokens := provider.NewTokens(e.srv.Client())
	b := bound(e, key)
	_, err := tokens.Token(context.Background(), b, base)
	require.NoError(t, err)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	changed := b
	changed.Value = egressapi.Value(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	tok, err := tokens.Token(context.Background(), changed, base)
	require.NoError(t, err)
	assert.Equal(t, "ghs_token2", tok, "the same key in PKCS #8 is another value, and obtains a token of its own")

	tokens.Forget(func(egressapi.SecretRef) bool { return false })
	tok, err = tokens.Token(context.Background(), changed, base)
	require.NoError(t, err)
	assert.Equal(t, "ghs_token3", tok, "a forgotten secret's token is not kept")
}

func TestTokens_FailsWithTheProvidersStatusAndNeverTheKeyOrTheJWT(t *testing.T) {
	k, key := newKey(t)
	e := newEndpoint(t, &k.PublicKey)
	e.status = http.StatusUnauthorized
	tokens := provider.NewTokens(e.srv.Client())

	_, err := tokens.Token(context.Background(), bound(e, key), base)
	require.Error(t, err)
	var pe *provider.Error
	require.ErrorAs(t, err, &pe)
	assert.Equal(t, "the provider answered 401", pe.Reason)
	require.Len(t, e.jwts, 1)
	assert.NotContains(t, err.Error(), e.jwts[0])
	assert.NotContains(t, err.Error(), "PRIVATE KEY")
}

func TestTokens_FailsForAKeyThatIsNotAnRSAKeyInPEM(t *testing.T) {
	k, _ := newKey(t)
	e := newEndpoint(t, &k.PublicKey)
	tokens := provider.NewTokens(e.srv.Client())
	for value, reason := range map[string]string{
		"not pem": "the App's key is not in PEM",
		"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n": "the App's key is not an RSA private key",
	} {
		_, err := tokens.Token(context.Background(), bound(e, value), base)
		var pe *provider.Error
		require.ErrorAs(t, err, &pe)
		assert.Equal(t, reason, pe.Reason)
	}
	assert.Zero(t, e.count(), "nothing is asked with a key that does not parse")
}

func TestTokens_FailsForAnAnswerThatIsNoToken(t *testing.T) {
	_, key := newKey(t)
	for name, answer := range map[string]string{
		"no token":            `{"expires_at":"2026-12-12T11:00:00Z"}`,
		"no expiry":           `{"token":"ghs_x"}`,
		"a token with spaces": `{"token":"ghs x","expires_at":"2026-12-12T11:00:00Z"}`,
		"not json":            `<html>`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(answer))
			}))
			defer srv.Close()
			b := egressapi.Bound{Secret: egressapi.SecretRef{Caller: "alice", Name: "app"}, Value: egressapi.Value(key),
				GitHubApp: &egressapi.GitHubApp{AppID: appID, InstallationID: installationID, API: srv.URL}}
			_, err := provider.NewTokens(srv.Client()).Token(context.Background(), b, base)
			var pe *provider.Error
			require.ErrorAs(t, err, &pe)
			assert.Equal(t, "the provider's answer is not a token", pe.Reason)
		})
	}
}
