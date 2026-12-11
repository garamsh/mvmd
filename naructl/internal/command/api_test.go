package command_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/garamsh/mvmd/naructl/internal/client"
)

// apiAuthority makes the deployment's TEST-ONLY Node API authority, which the fake Node serves from.
func apiAuthority(t *testing.T, dep deployment) {
	t.Helper()
	dep.authority(t, "api")
}

type specAPI struct {
	Spec struct {
		API *struct {
			Listen      string
			ClientCA    string `yaml:"clientCA"`
			Certificate string
			Key         string
		}
	}
}

func apiOf(t *testing.T, path string) *struct {
	Listen      string
	ClientCA    string `yaml:"clientCA"`
	Certificate string
	Key         string
} {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var u specAPI
	require.NoError(t, yaml.Unmarshal(b, &u))
	return u.Spec.API
}

func TestGenNode_WithoutASignerCarriesNoSpecAPI(t *testing.T) {
	dep := newDeployment(t)

	out := dep.node(t, "node-2")

	assert.Nil(t, apiOf(t, out))
	b, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "api:", "the user-data is the one v0.3.0 reads")
	validate(t, out)
}

// fakeNode is an in-memory Node API: a TLS 1.3 server that requires a client certificate from the
// API authority and speaks the wire shapes of naru ADR 0017 and naru ADR 0018, with a serving pair of the
// deployment's TEST-ONLY Node API authority.
type fakeNode struct {
	srv *httptest.Server

	mu                sync.Mutex
	revision          int
	requests          []string
	posted            map[string]any
	postRev           float64
	postMode          string
	postDry           bool
	logQuery          string
	stalenessRevision int
	// upgradeBody and upgradeQuery are what the last POST /v1/upgrade carried.
	upgradeBody  []byte
	upgradeQuery string
	// upgradeRefusal is the 422 body POST /v1/upgrade answers with, when it is not nil.
	upgradeRefusal map[string]any
	// lastUpgrade is the outcome GET /v1/version reports, when it is not nil.
	lastUpgrade map[string]any
	// extensionPath and extensionBody are what the last PUT /v1/extensions/ carried.
	extensionPath string
	extensionBody []byte
	// extensionRemoved is the path of the last DELETE /v1/extensions/.
	extensionRemoved string
	// signerSocket is the unix socket /v1/signer/ is forwarded to, as init forwards it, when it is not empty.
	signerSocket string
}

func newFakeNode(t *testing.T, dep deployment) *fakeNode { return newFakeNodeTLS(t, dep, 0) }

// newFakeNodeTLS is a fake Node whose TLS stops at maxTLS, when it is not 0.
func newFakeNodeTLS(t *testing.T, dep deployment, maxTLS uint16) *fakeNode {
	t.Helper()
	serving, err := dep.authority(t, "api").Server("node-2", net.IPv4(192, 168, 0, 20), net.IPv4(127, 0, 0, 1))
	require.NoError(t, err)
	pair, err := tls.X509KeyPair(serving.CertPEM, serving.KeyPEM)
	require.NoError(t, err)
	f := &fakeNode{revision: 4}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/version", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		f.mu.Lock()
		defer f.mu.Unlock()
		body := map[string]any{"version": "v9.9.9", "bootId": "boot-1", "uptimeSeconds": 125.5, "slot": "default"}
		if f.lastUpgrade != nil {
			body["lastUpgrade"] = f.lastUpgrade
		}
		writeJSON(w, 200, body)
	})
	mux.HandleFunc("GET /v1/services", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		writeJSON(w, 200, map[string]any{"services": []map[string]any{
			{"name": "etcd", "state": "running", "pid": 42, "restarts": 1, "startedAt": "2026-11-13T01:02:03Z"},
			{"name": "registry", "state": "stopped", "pid": 0, "restarts": 0},
			{"name": "naru-orchd", "state": "running", "pid": 7, "restarts": 0, "startedAt": "2026-11-13T01:02:04Z", "extension": "naru-orch"},
		}})
	})
	mux.HandleFunc("GET /v1/extensions", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		writeJSON(w, 200, map[string]any{"extensions": []map[string]any{
			{"sha256": strings.Repeat("a", 64), "size": 1234, "name": "naru-orch", "version": "v9.9.9", "services": []string{"naru-orchd", "naru-signer"}, "mounted": true, "mountPoint": "/usr/lib/naru/extensions/naru-orch"},
			{"sha256": strings.Repeat("b", 64), "size": 99, "name": "naru-orch", "version": "v9.9.8", "services": []string{"naru-orchd"}, "mounted": false},
		}})
	})
	mux.HandleFunc("PUT /v1/extensions/{sha256}", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.extensionPath, f.extensionBody = r.URL.Path, body
		f.mu.Unlock()
		writeJSON(w, 200, map[string]any{"sha256": r.PathValue("sha256"), "size": len(body), "name": "naru-orch", "version": "v9.9.9", "services": []string{"naru-orchd"}, "mounted": false})
	})
	mux.HandleFunc("DELETE /v1/extensions/{sha256}", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		f.mu.Lock()
		f.extensionRemoved = r.URL.Path
		f.mu.Unlock()
		if r.PathValue("sha256") == strings.Repeat("a", 64) {
			writeJSON(w, 409, map[string]any{"error": "the extension is mounted"})
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /v1/services/{name}/logs", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		f.mu.Lock()
		f.logQuery = r.URL.RawQuery
		f.mu.Unlock()
		if r.PathValue("name") != "etcd" {
			writeJSON(w, 404, map[string]any{"error": `no service named "` + r.PathValue("name") + `"`})
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "etcd: first\netcd: second\n")
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		f.mu.Lock()
		defer f.mu.Unlock()
		writeJSON(w, 200, map[string]any{"revision": f.revision, "config": map[string]any{
			"apiVersion": "naru.garam.sh/v1alpha1",
			"spec":       map[string]any{"api": map[string]any{"key": "REDACTED", "certificate": "CERT"}},
			"status":     map[string]any{"version": "v1.2.3", "revision": f.revision},
		}})
	})
	mux.HandleFunc("POST /v1/config", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		var body struct {
			Revision float64        `json:"revision"`
			Patch    map[string]any `json:"patch"`
			Mode     string         `json:"mode"`
			DryRun   bool           `json:"dryRun"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.posted, f.postRev, f.postMode, f.postDry = body.Patch, body.Revision, body.Mode, body.DryRun
		switch {
		case f.stalenessRevision != 0:
			writeJSON(w, 409, map[string]any{"error": "the request names revision 4 and the Node is at revision 5", "revision": f.stalenessRevision})
			return
		case body.Patch["invalid"] != nil:
			writeJSON(w, 422, map[string]any{"error": "spec.services[0].binary: must be an absolute path", "fields": []string{"spec.services[0].binary", "spec.files[1].path"}})
			return
		case body.Patch["failing"] != nil:
			writeJSON(w, 500, map[string]any{"error": "restart etcd failed after revision 5 was stored", "revision": 5})
			return
		}
		rev := int(body.Revision) + 1
		if body.DryRun {
			rev = int(body.Revision)
		}
		writeJSON(w, 200, map[string]any{"revision": rev, "mode": body.Mode, "dryRun": body.DryRun,
			"actions": []map[string]any{{"action": "store", "target": "config"}, {"action": "restart", "target": "etcd"}}})
	})
	mux.HandleFunc("POST /v1/reboot", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		writeJSON(w, 202, map[string]any{"actions": []map[string]any{{"action": "reboot", "target": "node"}}})
	})
	mux.HandleFunc("POST /v1/upgrade", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.upgradeBody, f.upgradeQuery = body, r.URL.RawQuery
		refusal := f.upgradeRefusal
		f.mu.Unlock()
		if refusal != nil {
			writeJSON(w, 422, refusal)
			return
		}
		writeJSON(w, 202, map[string]any{"actions": []map[string]any{{"action": "upgrade", "target": "v2"}, {"action": "reboot", "target": "node"}}})
	})
	mux.HandleFunc("/v1/signer/{path...}", func(w http.ResponseWriter, r *http.Request) {
		f.note(r)
		(&httputil.ReverseProxy{
			Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", f.signerSocket)
			}},
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.URL.Path = "http", "naru-signer", "/v1/"+pr.In.PathValue("path")
			},
		}).ServeHTTP(w, r)
	})
	// The handshake and the role come first, as they do in init: 403 for a certificate with no role
	// that allows the method.
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		need := "naru:reader"
		if r.Method != http.MethodGet {
			need = "naru:admin"
		}
		orgs := r.TLS.VerifiedChains[0][0].Subject.Organization
		if !slices.Contains(orgs, "naru:admin") && !slices.Contains(orgs, need) {
			writeJSON(w, 403, map[string]any{"error": "the client certificate's role does not allow this request"})
			return
		}
		mux.ServeHTTP(w, r)
	}))
	f.srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   maxTLS,
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    roots(t, filepath.Join(dep.ca, "api", "ca.pem")),
	}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeNode) note(r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
}

func (f *fakeNode) addr() string { return f.srv.Listener.Addr().(*net.TCPAddr).String() }

// clientFile makes a client file of the role for the fake Node.
func (f *fakeNode) clientFile(t *testing.T, dep deployment, role string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), role+".yaml")
	dep.clientFile(t, "api", role, f.addr(), out)
	return out
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "patch.yaml")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func TestVersion_PrintsWhatTheNodeReports(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)

	out, err := run(t, "version", "--config", node.clientFile(t, dep, "reader"))

	require.NoError(t, err, out)
	assert.Contains(t, out, "v9.9.9")
	assert.Contains(t, out, "boot-1")
	assert.Contains(t, out, "2m5s", "the uptime")
	assert.Equal(t, []string{"GET /v1/version"}, node.requests)
}

func TestServices_PrintsEachServicesState(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)

	out, err := run(t, "services", "--config", node.clientFile(t, dep, "reader"), "--endpoint", node.addr())

	require.NoError(t, err, out)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.Len(t, lines, 4)
	assert.Equal(t, []string{"NAME", "STATE", "PID", "RESTARTS", "STARTED", "EXTENSION"}, strings.Fields(lines[0]))
	assert.Equal(t, []string{"etcd", "running", "42", "1", "2026-11-13T01:02:03Z"}, strings.Fields(lines[1]))
	assert.Equal(t, []string{"registry", "stopped", "0", "0"}, strings.Fields(lines[2]))
	assert.Equal(t, []string{"naru-orchd", "running", "7", "0", "2026-11-13T01:02:04Z", "naru-orch"}, strings.Fields(lines[3]), "a service names its extension")
}

func TestLogs_PrintsTheKeptLinesAndFollowAsksTheNodeToStream(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	cfg := node.clientFile(t, dep, "reader")

	out, err := run(t, "logs", "etcd", "--config", cfg)
	require.NoError(t, err, out)
	assert.Equal(t, "etcd: first\netcd: second\n", out)
	assert.Empty(t, node.logQuery, "no follow without -f")

	out, err = run(t, "logs", "--config", cfg, "-f", "etcd")
	require.NoError(t, err, out)
	assert.Equal(t, "etcd: first\netcd: second\n", out)
	assert.Equal(t, "follow=true", node.logQuery)
}

func TestLogs_AnUnknownServiceIsOneLineAndExitCode1(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)

	out, err := run(t, "logs", "nope", "--config", node.clientFile(t, dep, "reader"))

	require.Error(t, err)
	assert.Contains(t, out, `404 Not Found: no service named "nope"`)
	_, err = run(t, "logs", "--config", node.clientFile(t, dep, "reader"))
	assert.Error(t, err, "a service name is required")
	_, err = run(t, "logs", "etcd", "registry", "--config", node.clientFile(t, dep, "reader"))
	assert.Error(t, err, "and only one")
}

func TestGetConfig_PrintsOneYAMLDocumentOfTheConfigurationAndItsStatusAsTheNodeRedactedIt(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	cfg := node.clientFile(t, dep, "reader")

	out, err := run(t, "get", "config", "--config", cfg)

	require.NoError(t, err, out)
	var got struct {
		APIVersion string `yaml:"apiVersion"`
		Spec       map[string]any
		Status     struct {
			Version  string
			Revision int
		}
	}
	require.NoError(t, yaml.Unmarshal([]byte(out), &got), "the output is one YAML document")
	assert.Equal(t, "naru.garam.sh/v1alpha1", got.APIVersion)
	assert.Equal(t, "v1.2.3", got.Status.Version)
	assert.Equal(t, 4, got.Status.Revision)
	assert.Contains(t, out, "key: REDACTED")
	file, err := os.ReadFile(cfg)
	require.NoError(t, err)
	var f struct{ Key string }
	require.NoError(t, yaml.Unmarshal(file, &f))
	assert.NotContains(t, out, strings.TrimSpace(f.Key), "the client's own key is never printed")
}

func TestApply_SendsThePatchAgainstTheRevisionItReadAndPrintsTheActions(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	cfg := node.clientFile(t, dep, "admin")
	patch := writeFile(t, "spec:\n  services:\n    - name: etcd\n      args: [--a, --b]\n")

	out, err := run(t, "apply", "-f", patch, "--config", cfg)

	require.NoError(t, err, out)
	assert.Equal(t, []string{"GET /v1/config", "POST /v1/config"}, node.requests, "the revision is read first")
	assert.EqualValues(t, 4, node.postRev, "the patch is against the revision read")
	assert.Equal(t, "no-reboot", node.postMode, "the default mode")
	assert.False(t, node.postDry)
	assert.Equal(t, map[string]any{"spec": map[string]any{"services": []any{map[string]any{"name": "etcd", "args": []any{"--a", "--b"}}}}}, node.posted)
	assert.Contains(t, out, "applied revision 5, mode no-reboot")
	assert.Contains(t, out, "  store config\n  restart etcd\n")
}

func TestApply_TakesTheModeAndDryRunAndAJSONPatch(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	cfg := node.clientFile(t, dep, "admin")

	out, err := run(t, "apply", "-f", writeFile(t, `{"spec": {"controlPlane": true}}`), "--config", cfg, "--mode", "staged", "--dry-run")

	require.NoError(t, err, out)
	assert.Equal(t, "staged", node.postMode)
	assert.True(t, node.postDry)
	assert.Equal(t, map[string]any{"spec": map[string]any{"controlPlane": true}}, node.posted)
	assert.Contains(t, out, "dry run at revision 4, mode staged: nothing was done")
}

func TestApply_TheRebootModeIsSentAndItsActionsPrinted(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	cfg := node.clientFile(t, dep, "admin")

	out, err := run(t, "apply", "-f", writeFile(t, `{"spec": {"network": {"forwarding": ["ipv4"]}}}`), "--config", cfg, "--mode", "reboot")

	require.NoError(t, err, out)
	assert.Equal(t, "reboot", node.postMode)
	assert.Contains(t, out, "applied revision 5, mode reboot")
}

func TestReboot_AsksTheNodeAndPrintsTheActionItAccepted(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)

	out, err := run(t, "reboot", "--config", node.clientFile(t, dep, "admin"))

	require.NoError(t, err, out)
	assert.Equal(t, []string{"POST /v1/reboot"}, node.requests)
	assert.Equal(t, "the Node accepted the reboot:\n  reboot node\n", out)
}

func TestReboot_AReaderIsRefusedWithTheNodesReason(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)

	out, err := run(t, "reboot", "--config", node.clientFile(t, dep, "reader"))

	require.Error(t, err)
	assert.Equal(t, "403 Forbidden: the client certificate's role does not allow this request", out)
}

func TestApply_ARefusalIsOneLineWithTheNodesReasonAndExitCode1(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	admin := node.clientFile(t, dep, "admin")

	// control: a patch the Node accepts, with the same client
	_, err := run(t, "apply", "-f", writeFile(t, "ok: true"), "--config", admin)
	require.NoError(t, err)

	t.Run("422 names the fields", func(t *testing.T) {
		out, err := run(t, "apply", "-f", writeFile(t, "invalid: true"), "--config", admin)
		require.Error(t, err)
		assert.Equal(t, "422 Unprocessable Entity: spec.services[0].binary: must be an absolute path (fields: spec.services[0].binary, spec.files[1].path)", out)
	})
	t.Run("409 names the current revision", func(t *testing.T) {
		node.mu.Lock()
		node.stalenessRevision = 5
		node.mu.Unlock()
		out, err := run(t, "apply", "-f", writeFile(t, "ok: true"), "--config", admin)
		require.Error(t, err)
		assert.Equal(t, "409 Conflict: the request names revision 4 and the Node is at revision 5", out)
		node.mu.Lock()
		node.stalenessRevision = 0
		node.mu.Unlock()
	})
	t.Run("403 for a reader", func(t *testing.T) {
		out, err := run(t, "apply", "-f", writeFile(t, "ok: true"), "--config", node.clientFile(t, dep, "reader"))
		require.Error(t, err)
		assert.Equal(t, "403 Forbidden: the client certificate's role does not allow this request", out)
	})
	t.Run("500 is one line too", func(t *testing.T) {
		out, err := run(t, "apply", "-f", writeFile(t, "failing: true"), "--config", admin)
		require.Error(t, err)
		assert.Equal(t, "500 Internal Server Error: restart etcd failed after revision 5 was stored", out)
	})
}

func TestApply_RefusesWhatItCannotSendBeforeAnyRequest(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	cfg := node.clientFile(t, dep, "admin")
	patch := writeFile(t, "ok: true")

	for name, args := range map[string][]string{
		"an unknown mode":           {"apply", "-f", patch, "--config", cfg, "--mode", "sometimes"},
		"no patch":                  {"apply", "--config", cfg},
		"a patch file that is none": {"apply", "-f", filepath.Join(t.TempDir(), "missing"), "--config", cfg},
		"a patch that is a list":    {"apply", "-f", writeFile(t, "- a\n- b\n"), "--config", cfg},
		"a patch that is empty":     {"apply", "-f", writeFile(t, ""), "--config", cfg},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := run(t, args...)
			assert.Error(t, err)
			assert.NotContains(t, node.requests, "POST /v1/config")
		})
	}
}

func TestClientCommands_NeedAClientFileTheNodeTrustsAndAKnownNode(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	good := node.clientFile(t, dep, "reader")
	_, err := run(t, "version", "--config", good)
	require.NoError(t, err, "control: the file of the Node's own authority works")

	other := newDeployment(t)
	apiAuthority(t, other)
	foreign := node.clientFile(t, other, "admin")

	for name, args := range map[string][]string{
		"no --config":                          {"version"},
		"a client file from another authority": {"version", "--config", foreign},
		"a missing client file":                {"version", "--config", filepath.Join(t.TempDir(), "none")},
		"a node that is a name":                {"version", "--config", good, "--endpoint", "node-1"},
		"a Node nothing listens on":            {"version", "--config", good, "--endpoint", "127.0.0.1:1"},
		"extra arguments":                      {"version", "--config", good, "extra"},
		"an unknown get":                       {"get", "nodes", "--config", good},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := run(t, args...)
			assert.Error(t, err)
		})
	}
}

func TestClientCommands_AMalformedClientFileIsReportedWithoutItsText(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	file, err := os.ReadFile(node.clientFile(t, dep, "admin"))
	require.NoError(t, err)
	var f struct{ Key string }
	require.NoError(t, yaml.Unmarshal(file, &f))
	// The key where a list belongs: a parser's type error would quote it.
	bad := writeFile(t, "endpoints: "+yamlQuote(f.Key)+"\nca: x\ncertificate: x\nkey: x\n")

	out, err := run(t, "version", "--config", bad)

	require.Error(t, err)
	assert.Contains(t, out, "is not a client file")
	assert.NotContains(t, out, "PRIVATE KEY")
	assert.NotContains(t, out, strings.TrimSpace(strings.Split(f.Key, "\n")[1]), "no line of the key")
}

func yamlQuote(s string) string {
	b, _ := yaml.Marshal(s)
	return string(b)
}

func TestClientCommands_ANodeThatStopsAtTLS12IsRefused(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	current := newFakeNodeTLS(t, dep, tls.VersionTLS13)
	old := newFakeNodeTLS(t, dep, tls.VersionTLS12)

	_, err := run(t, "version", "--config", current.clientFile(t, dep, "reader"))
	require.NoError(t, err, "control: the same Node over TLS 1.3 is served")
	out, err := run(t, "version", "--config", old.clientFile(t, dep, "reader"))

	require.Error(t, err, out)
	assert.Empty(t, old.requests, "no request crossed a TLS 1.2 connection")
}

func TestClientCommands_ANodeWhoseCertificateTheFilesAuthorityDidNotIssueIsRefused(t *testing.T) {
	dep := newDeployment(t)
	apiAuthority(t, dep)
	node := newFakeNode(t, dep)
	good := node.clientFile(t, dep, "reader")

	_, err := run(t, "version", "--config", good)
	require.NoError(t, err, "control: the file whose CA issued the Node's certificate is served")
	before := len(node.requests)

	f, err := client.LoadFile(good)
	require.NoError(t, err)
	dep.authority(t, "host")
	other, err := os.ReadFile(filepath.Join(dep.ca, "host", "ca.pem"))
	require.NoError(t, err)
	f.CA = string(other)
	path := filepath.Join(t.TempDir(), "wrong.yaml")
	require.NoError(t, f.Write(path))

	out, err := run(t, "version", "--config", path)
	require.Error(t, err, out)
	assert.Contains(t, err.Error(), "certificate")
	assert.Len(t, node.requests, before, "no request crossed a connection to an unverified Node")
}

func TestNodeAPICommands_NameTheirCallerByAClientFileOrByAPersonFileAndNotBoth(t *testing.T) {
	tests := map[string]struct {
		args []string
		want string
	}{
		"neither":                          {[]string{"version"}, "--config or --identity is required"},
		"both":                             {[]string{"version", "--config", "c.yaml", "--identity", "p"}, "give one"},
		"a person file with no passphrase": {[]string{"version", "--identity", "p", "--host-ca", "ca", "--endpoint", "10.0.0.1"}, "--passphrase-file is required"},
		"a person file with no endpoint":   {[]string{"version", "--identity", "p", "--passphrase-file", "f", "--host-ca", "ca"}, "--endpoint is required"},
		"a person file with no authority":  {[]string{"version", "--identity", "p", "--passphrase-file", "f", "--endpoint", "10.0.0.1"}, "--host-ca is required"},
		"an authority with no person file": {[]string{"version", "--config", "c.yaml", "--host-ca", "ca"}, "--host-ca has no effect without --identity"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := run(t, tt.args...)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}

	_, err := run(t, "version", "--identity", "missing.person", "--passphrase-file", "missing.pass", "--host-ca", "ca", "--endpoint", "10.0.0.1")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "is required", "the control: a complete --identity form passes the flag check and fails on its files")
}
