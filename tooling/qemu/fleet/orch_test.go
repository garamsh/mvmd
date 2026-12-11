//go:build qemu_real

package fleet_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/lib/identity"
)

// get is a request to the orch of control host i as root, over mutual TLS: the status and the body.
// Root's key is in its person file only (mvmctl operator person removes the plain key), so the
// request opens the file with the fleet's passphrase.
func (f *fleet) get(i int, method, path string) (int, []byte) {
	f.t.Helper()
	enc, err := os.ReadFile(f.root.file)
	require.NoError(f.t, err)
	pass, err := os.ReadFile(f.pass)
	require.NoError(f.t, err)
	p, err := identity.DecryptPerson(strings.TrimSpace(string(pass)), enc)
	require.NoError(f.t, err)
	pair := tls.Certificate{Certificate: [][]byte{p.Cert.Raw}, PrivateKey: p.Key}
	pool := x509.NewCertPool()
	require.True(f.t, pool.AppendCertsFromPEM([]byte(f.orchCA)))
	cl := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{pair}, RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	req, err := http.NewRequest(method, f.orchURL(i)+path, nil)
	require.NoError(f.t, err)
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

type hostJSON struct {
	ID       string            `json:"id"`
	Region   string            `json:"region"`
	Labels   map[string]string `json:"labels"`
	LastSeen time.Time         `json:"lastSeen"`
	// MeshAddress is the address of the profile's mesh pool orch gave the host.
	MeshAddress string `json:"meshAddress"`
}

func (f *fleet) hostList(i int) []hostJSON {
	code, b := f.get(i, http.MethodGet, "/v1/hosts")
	if code != http.StatusOK {
		return nil
	}
	var hs []hostJSON
	_ = json.Unmarshal(b, &hs)
	return hs
}

type groupJSON struct {
	Spec struct {
		Count int `json:"count"`
	} `json:"spec"`
	Hash     string `json:"hash"`
	Observed bool   `json:"observed"`
	Members  []struct {
		ID           string `json:"id"`
		Host         string `json:"host"`
		TemplateHash string `json:"templateHash"`
		Phase        string `json:"phase"`
	} `json:"members"`
}

func (f *fleet) group(i int, name string) (groupJSON, bool) {
	code, b := f.get(i, http.MethodGet, "/v1/groups/"+name)
	var g groupJSON
	return g, code == http.StatusOK && json.Unmarshal(b, &g) == nil
}

// running is the members of the group that run, by host ID.
func (g groupJSON) running() map[string]int {
	out := map[string]int{}
	for _, m := range g.Members {
		if m.Phase == "running" {
			out[m.Host]++
		}
	}
	return out
}

func (g groupJSON) count(phase string) int {
	n := 0
	for _, m := range g.Members {
		if m.Phase == phase {
			n++
		}
	}
	return n
}

// groupFile is the group's spec as the operator's file, with the knobs the scenarios change. Its
// image is the one every host's registry serves.
func (f *fleet) groupFile(name string, count, memoryMiB int, extra string) string {
	// A stateful group may not surge: two instances would run at once.
	surge := 1
	if strings.Contains(extra, "stateful: true") {
		surge = 0
	}
	return f.file(fmt.Sprintf("%s-%d-%d.yaml", name, count, memoryMiB), fmt.Sprintf(`name: %s
count: %d
region: eu-1
template:
  form: image
  cpus: 1
  memoryMiB: %d
  version: %s@%s
  rootDiskBytes: 1073741824
rollout: {maxUnavailable: 1, maxSurge: %d}
minAvailable: %d
%s`, name, count, memoryMiB, image.Repository, image.Digest, surge, max(count-1, 0), extra))
}
