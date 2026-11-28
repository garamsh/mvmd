package command_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/garamsh/naru/lib/layout/pki"
)

func TestGenHostCA_WritesTheAuthorityUnderHostAndRefusesToReplaceIt(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)

	key, err := os.Stat(filepath.Join(dep.ca, "host", "ca.key"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), key.Mode().Perm())
	_, err = os.Stat(filepath.Join(dep.ca, "host", "ca.pem"))
	require.NoError(t, err)

	out, err := run(t, "gen", "host-ca", "--ca-dir", dep.ca)
	assert.Error(t, err, "a second authority would replace the first")
	assert.Contains(t, out, "already holds")
}

func TestGenHostClient_TheRoleIsTheOrganizationTheHostAuthoritySigns(t *testing.T) {
	dep := newDeployment(t)
	_, err := run(t, "gen", "host-client", "--ca-dir", dep.ca, "--role", "reader", "--endpoint", "192.168.0.10", "--out", filepath.Join(t.TempDir(), "c.yaml"))
	assert.Error(t, err, "no host authority yet")

	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	for role, org := range map[string]string{"provisioner": "naru:host-provisioner", "reader": "naru:host-reader"} {
		out := filepath.Join(t.TempDir(), "c.yaml")
		mustRun(t, "gen", "host-client", "--ca-dir", dep.ca, "--role", role, "--endpoint", "192.168.0.10", "--out", out)
		var f struct {
			Endpoints   []string
			Certificate string
		}
		b, err := os.ReadFile(out)
		require.NoError(t, err)
		require.NoError(t, yaml.Unmarshal(b, &f))
		assert.Equal(t, []string{"192.168.0.10:7443"}, f.Endpoints)
		assert.Equal(t, []string{org}, certOf(t, f.Certificate).Subject.Organization)
		st, _ := os.Stat(out)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	}
	_, err = run(t, "gen", "host-client", "--ca-dir", dep.ca, "--role", "admin", "--endpoint", "192.168.0.10", "--out", filepath.Join(t.TempDir(), "c.yaml"))
	assert.Error(t, err, "admin is a Node API role")
}

func TestGenNode_HostFlagsGiveSpecHostAndAServingPairWithoutTheAuthorityKey(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	hostKey, err := os.ReadFile(filepath.Join(dep.ca, "host", "ca.key"))
	require.NoError(t, err)

	path := dep.node(t, "node-1", "--host-region", "eu-1", "--host-label", "disk=ssd", "--host-label", "tier=gold")
	assert.Contains(t, validate(t, path), "", "naru-init accepts it")
	u := parse(t, path)
	for _, f := range []string{"tls.crt", "tls.key", "client-ca.crt"} {
		_, ok := u.file("/run/naru-hostd/" + f)
		assert.True(t, ok, f)
	}
	assert.Contains(t, u.names(), "naru-hostd")
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(b), "region: eu-1")
	for _, f := range u.Spec.Files {
		assert.NotContains(t, f.Content, strings.TrimSpace(string(hostKey)), "the authority's key is not carried in %s", f.Path)
	}

	plain := parse(t, dep.node(t, "node-2"))
	assert.NotContains(t, plain.names(), "naru-hostd", "the control: without the flags there is no host API")
	_, ok := plain.file("/run/naru-hostd/tls.crt")
	assert.False(t, ok)
}

func TestGenNode_HostLabelsNeedARegionAndTheAuthority(t *testing.T) {
	dep := newDeployment(t)
	out := filepath.Join(t.TempDir(), "n.yaml")
	args := func(extra ...string) []string {
		return append([]string{
			"gen", "node", "--ca-dir", dep.ca, "--name", "node-1", "--address", "192.168.0.10/24",
			"--machine-prefix", "10.200.1.0/24",
			"--firecracker-sha256", d("7"), "--out", out,
		}, extra...)
	}
	_, err := run(t, args("--host-label", "a=b")...)
	assert.Error(t, err, "a label without a region")
	_, err = run(t, args("--host-region", "eu-1")...)
	assert.Error(t, err, "no host authority was generated")
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	_, err = run(t, args("--host-region", "eu-1", "--host-label", "novalue")...)
	assert.Error(t, err, "a label is key=value")
	mustRun(t, args("--host-region", "eu-1", "--host-label", "a=b")...)
}

// hostServer serves canned answers over mutual TLS from the host authority of dep, and returns its
// address.
func hostServer(t *testing.T, dep deployment, h http.Handler) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dep.ca, "host", "ca.pem"))
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(b))
	// A throwaway serving pair from the same authority, as a Node's.
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	cert := servingPair(t, dep, net.ParseIP("127.0.0.1"))
	srv.TLS.Certificates = []tls.Certificate{cert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func TestMicrovm_CreateGetListDeleteSpeakTheHostAPIOverMutualTLS(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	var got map[string]any
	mux := http.NewServeMux()
	vm := map[string]any{"name": "web", "machineId": "web", "state": "running", "addresses": []string{"10.200.1.2"}, "cpu": 2, "memory": 1 << 28, "network": "neta"}
	mux.HandleFunc("POST /v1/microvms", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(vm)
	})
	mux.HandleFunc("GET /v1/microvms", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"microvms": []any{vm}})
	})
	mux.HandleFunc("GET /v1/microvms/web", func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(vm) })
	mux.HandleFunc("POST /v1/microvms/web/stop", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "web", "state": "stopped"})
	})
	mux.HandleFunc("POST /v1/microvms/web/start", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "web", "state": "running"})
	})
	mux.HandleFunc("DELETE /v1/microvms/web", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /v1/host", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"region": "eu-1", "labels": map[string]string{"disk": "ssd"}})
	})
	addr := hostServer(t, dep, mux)
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	mustRun(t, "gen", "host-client", "--ca-dir", dep.ca, "--role", "provisioner", "--endpoint", addr, "--out", cfg)

	out, err := run(t, "microvm", "create", "--config", cfg, "--name", "web", "--image", "r.example/app@sha256:"+d("1"), "--cpu", "2", "--disk", "data=1024,ro")
	require.NoError(t, err, out)
	assert.Contains(t, out, "created web")
	assert.EqualValues(t, "web", got["name"])
	assert.EqualValues(t, 2, got["cpu"])
	assert.Equal(t, []any{map[string]any{"name": "data", "sizeBytes": float64(1024), "readOnly": true}}, got["disks"])

	assert.NotContains(t, got, "network", "a microVM is on no network unless it is asked to be")

	out, err = run(t, "microvm", "create", "--config", cfg, "--name", "web", "--image", "r.example/app@sha256:"+d("1"), "--network", "neta")
	require.NoError(t, err, out)
	assert.EqualValues(t, "neta", got["network"])
	body := filepath.Join(t.TempDir(), "r.json")
	require.NoError(t, os.WriteFile(body, []byte(`{"name":"web","image":"r.example/app@sha256:`+d("1")+`","cpu":1,"memory":1024,"network":"netb"}`), 0o600))
	out, err = run(t, "microvm", "create", "--config", cfg, "-f", body)
	require.NoError(t, err, out)
	assert.EqualValues(t, "netb", got["network"], "the file's request names the network too")
	_, err = run(t, "microvm", "create", "--config", cfg, "-f", body, "--network", "neta")
	assert.Error(t, err, "-f and --network do not mix")

	out, err = run(t, "microvm", "list", "--config", cfg)
	require.NoError(t, err, out)
	assert.Contains(t, out, "10.200.1.2")
	out, err = run(t, "microvm", "get", "--config", cfg, "web")
	require.NoError(t, err, out)
	assert.Contains(t, out, `"state": "running"`)
	assert.Contains(t, out, `"network": "neta"`, "get shows the network the host keeps")
	out, err = run(t, "microvm", "stop", "--config", cfg, "web")
	require.NoError(t, err, out)
	assert.Contains(t, out, "stop web: stopped")
	out, err = run(t, "microvm", "start", "--config", cfg, "web")
	require.NoError(t, err, out)
	assert.Contains(t, out, "start web: running")
	out, err = run(t, "microvm", "delete", "--config", cfg, "web")
	require.NoError(t, err, out)
	assert.Contains(t, out, "deleted web")
	out, err = run(t, "host", "--config", cfg)
	require.NoError(t, err, out)
	assert.Contains(t, out, `"region": "eu-1"`)

	_, err = run(t, "microvm", "create", "--config", cfg, "--name", "web", "--image", "x", "-f", "r.json")
	assert.Error(t, err, "-f and the flags do not mix")
	_, err = run(t, "microvm", "create", "--config", cfg, "--name", "web", "--image", "x", "--disk", "bad")
	assert.Error(t, err)
}

func TestHost_PrintsTheNaruVersionTheSlotAndTheLastUpgradeTheHostReports(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	answer := map[string]any{"region": "eu-1", "labels": map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/host", func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(answer) })
	addr := hostServer(t, dep, mux)
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	mustRun(t, "gen", "host-client", "--ca-dir", dep.ca, "--role", "reader", "--endpoint", addr, "--out", cfg)

	// The control: a host that reports no version prints none.
	out, err := run(t, "host", "--config", cfg)
	require.NoError(t, err, out)
	assert.NotContains(t, out, `"naru"`)

	answer["naru"] = map[string]any{"version": "v0.1.0-dev.14", "slot": "trial", "lastUpgrade": map[string]any{
		"from": "v0.1.0-dev.13", "to": "v0.1.0-dev.14", "result": "rolled back", "reason": "a service stopped", "time": "2026-11-23T10:00:00Z"}}
	out, err = run(t, "host", "--config", cfg)
	require.NoError(t, err, out)
	assert.Contains(t, out, `"version": "v0.1.0-dev.14"`)
	assert.Contains(t, out, `"slot": "trial"`)
	assert.Contains(t, out, `"result": "rolled back"`)
	assert.Contains(t, out, `"reason": "a service stopped"`)
	assert.Contains(t, out, `"from": "v0.1.0-dev.13"`)
}

// servingPair is a serving pair of the host authority of dep for ip.
func servingPair(t *testing.T, dep deployment, ip net.IP) tls.Certificate {
	t.Helper()
	ca, err := pki.Load(filepath.Join(dep.ca, "host"))
	require.NoError(t, err)
	p, err := ca.Server("test", ip)
	require.NoError(t, err)
	c, err := tls.X509KeyPair(p.CertPEM, p.KeyPEM)
	require.NoError(t, err)
	return c
}

func TestMicrovmCreate_TheOSFormFlagsSendTheBootSetAndTheSeedAndRefuseTheImageFormsFlags(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	var got map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/microvms", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "vm", "state": "running"})
	})
	addr := hostServer(t, dep, mux)
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	mustRun(t, "gen", "host-client", "--ca-dir", dep.ca, "--role", "provisioner", "--endpoint", addr, "--out", cfg)
	seed := filepath.Join(t.TempDir(), "user-data")
	require.NoError(t, os.WriteFile(seed, []byte("#cloud-config\n"), 0o600))

	out, err := run(t, "microvm", "create", "--config", cfg, "--name", "vm", "--boot-set", "alpine", "--cmdline", "quiet",
		"--seed", seed, "--data-disk", "4096")
	require.NoError(t, err, out)
	assert.EqualValues(t, "alpine", got["bootSet"])
	assert.EqualValues(t, "quiet", got["cmdline"])
	assert.EqualValues(t, "I2Nsb3VkLWNvbmZpZwo=", got["seed"], "the user-data in base64")
	assert.EqualValues(t, 4096, got["dataDisk"])
	assert.NotContains(t, got, "podPrefix")
	assert.NotContains(t, got, "image")

	_, err = run(t, "microvm", "create", "--config", cfg, "--name", "vm", "--boot-set", "alpine", "--seed", seed, "--data-disk", "4096", "--image", "x")
	assert.Error(t, err, "an image and a boot set do not mix")
	_, err = run(t, "microvm", "create", "--config", cfg, "--name", "vm", "--boot-set", "alpine", "--data-disk", "4096")
	assert.Error(t, err, "the OS form needs a seed")
}

// release writes the files of a release's boot set into a directory and returns the manifest's path.
func releaseBootSet(t *testing.T, kernel, initramfs string) string {
	t.Helper()
	dir := t.TempDir()
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	require.NoError(t, os.WriteFile(filepath.Join(dir, "naru-node-kernel-v1"), []byte(kernel), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "naru-node-initramfs-v1"), []byte(initramfs), 0o600))
	manifest := `{"name":"naru-node-v1","version":"v1",` +
		`"kernel":{"file":"naru-node-kernel-v1","sha256":"` + sum(kernel) + `","bytes":` + strconv.Itoa(len(kernel)) + `},` +
		`"initramfs":{"file":"naru-node-initramfs-v1","sha256":"` + sum(initramfs) + `","bytes":` + strconv.Itoa(len(initramfs)) + `}}`
	p := filepath.Join(dir, "naru-node-v1.json")
	require.NoError(t, os.WriteFile(p, []byte(manifest), 0o600))
	return p
}

func TestHostBootSet_AddStreamsTheManifestsFilesInOrderAndRemoveNamesTheSet(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	got := map[string]string{}
	var order []string
	var removed string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/boot-sets", func(w http.ResponseWriter, r *http.Request) {
		mr, err := r.MultipartReader()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(p)
			got[p.FormName()] = string(b)
			order = append(order, p.FormName())
		}
		_ = json.NewEncoder(w).Encode(map[string]any{})
	})
	mux.HandleFunc("DELETE /v1/boot-sets/{name}", func(w http.ResponseWriter, r *http.Request) {
		removed = r.PathValue("name")
		w.WriteHeader(http.StatusNoContent)
	})
	addr := hostServer(t, dep, mux)
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	mustRun(t, "gen", "host-client", "--ca-dir", dep.ca, "--role", "provisioner", "--endpoint", addr, "--out", cfg)
	manifest := releaseBootSet(t, "the kernel", "the initramfs")

	out, err := run(t, "host", "boot-set", "add", manifest, "--config", cfg)
	require.NoError(t, err, out)
	assert.Contains(t, out, "added boot set naru-node-v1")
	assert.Equal(t, []string{"boot-set", "kernel", "initramfs"}, order)
	assert.Equal(t, "the kernel", got["kernel"])
	assert.Equal(t, "the initramfs", got["initramfs"])
	var req map[string]string
	require.NoError(t, json.Unmarshal([]byte(got["boot-set"]), &req))
	assert.Equal(t, map[string]string{
		"name": "naru-node-v1", "kernelSha256": sha256Hex("the kernel"), "initramfsSha256": sha256Hex("the initramfs"),
	}, req)

	out, err = run(t, "host", "boot-set", "remove", "naru-node-v1", "--config", cfg)
	require.NoError(t, err, out)
	assert.Equal(t, "naru-node-v1", removed)

	_, err = run(t, "host", "boot-set", "add", "--config", cfg)
	assert.Error(t, err, "add needs a manifest")
	_, err = run(t, "host", "boot-set", "frob", "--config", cfg)
	assert.Error(t, err)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestHostBootSet_AddReportsTheHostsRefusalAndRefusesAManifestThatNamesAPath(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/boot-sets", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":"the kernel's SHA-256 is not the one named"}`))
	})
	addr := hostServer(t, dep, mux)
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	mustRun(t, "gen", "host-client", "--ca-dir", dep.ca, "--role", "provisioner", "--endpoint", addr, "--out", cfg)

	out, err := run(t, "host", "boot-set", "add", releaseBootSet(t, "k", "i"), "--config", cfg)
	require.Error(t, err)
	assert.Contains(t, out, "422")
	assert.Contains(t, out, "SHA-256")

	dir := t.TempDir()
	bad := filepath.Join(dir, "naru-node-v1.json")
	require.NoError(t, os.WriteFile(bad, []byte(`{"name":"x","version":"v1","kernel":{"file":"../etc/passwd","sha256":"`+d("a")+`","bytes":1},"initramfs":{"file":"i","sha256":"`+d("b")+`","bytes":1}}`), 0o600))
	out, err = run(t, "host", "boot-set", "add", bad, "--config", cfg)
	require.Error(t, err)
	assert.Contains(t, out, "not a file name")
}

// namedServer serves h over mutual TLS with a certificate of the authority under dep.ca/<authority>
// that names only id, a DNS name, as a host that joined from the install seed does, and returns its
// address.
func namedServer(t *testing.T, dep deployment, authority, id string, h http.Handler) string {
	t.Helper()
	ca, err := pki.Load(filepath.Join(dep.ca, authority))
	require.NoError(t, err)
	certBlock, _ := pem.Decode(ca.CertPEM)
	require.NotNil(t, certBlock)
	issuer, err := x509.ParseCertificate(certBlock.Bytes)
	require.NoError(t, err)
	keyBlock, _ := pem.Decode(ca.KeyPEM)
	require.NotNil(t, keyBlock)
	issuerKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: id},
		DNSNames:     []string{id},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(issuer)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func TestHost_ServerNameVerifiesTheCertificateAgainstTheHostIDInsteadOfTheAddress(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	const id = "h-0123456789abcdef"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/host", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"region": "eu-1"})
	})
	addr := namedServer(t, dep, "host", id, mux)
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	mustRun(t, "gen", "host-client", "--ca-dir", dep.ca, "--role", "reader", "--endpoint", addr, "--out", cfg)

	out, err := run(t, "host", "--config", cfg)
	require.Error(t, err, "the certificate names no address, so verifying the address fails: %s", out)
	assert.Contains(t, err.Error(), "names none of [127.0.0.1]")

	out, err = run(t, "host", "--config", cfg, "--server-name", id)
	require.NoError(t, err, out)
	assert.Contains(t, out, `"region": "eu-1"`)

	_, err = run(t, "host", "--config", cfg, "--server-name", "h-ffffffffffffffff")
	assert.Error(t, err, "a name the certificate does not hold is refused")
	_, err = run(t, "microvm", "list", "--config", cfg, "--server-name", "h-ffffffffffffffff")
	assert.Error(t, err, "every host API command takes the flag and verifies by it")
	out, err = run(t, "microvm", "list", "--config", cfg, "--server-name", id)
	assert.NotContains(t, fmt.Sprint(err), "certificate", "the right name passes the handshake on another command: %s", out)
}

func TestVersion_ServerNameReachesANodeAPIWhoseCertificateNamesOnlyTheHostID(t *testing.T) {
	dep := newDeployment(t)
	mustRun(t, "gen", "api-ca", "--ca-dir", dep.ca)
	const id = "h-0123456789abcdef"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"version": "v9.9.9", "bootId": "b", "uptimeSeconds": 1})
	})
	addr := namedServer(t, dep, "api", id, mux)
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	mustRun(t, "gen", "api-client", "--ca-dir", dep.ca, "--role", "reader", "--endpoint", addr, "--out", cfg)

	out, err := run(t, "version", "--config", cfg)
	require.Error(t, err, "the certificate names no address: %s", out)
	assert.Contains(t, err.Error(), "names none of [127.0.0.1]")

	out, err = run(t, "version", "--config", cfg, "--server-name", id)
	require.NoError(t, err, out)
	assert.Contains(t, out, "v9.9.9")

	_, err = run(t, "version", "--config", cfg, "--server-name", "h-ffffffffffffffff")
	assert.Error(t, err, "a name the certificate does not hold is refused")
}
