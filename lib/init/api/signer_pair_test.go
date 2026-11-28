package api_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/lib/init/config"
	"github.com/garamsh/naru/lib/init/pkitest"
)

// replace writes data to name in dir by a rename, as the signer writes its files.
func replace(t *testing.T, dir, name, data string) {
	t.Helper()
	tmp := filepath.Join(dir, "."+name)
	require.NoError(t, os.WriteFile(tmp, []byte(data), 0o600))
	require.NoError(t, os.Rename(tmp, filepath.Join(dir, name)))
}

// writePair has the signer's files hold a pair ca issued and the pool of clients.
func (r *rig) writePair(t *testing.T, ca pkitest.CA, clients string) {
	t.Helper()
	cert, key := pkitest.Issue(t, ca)
	replace(t, r.nodeDir, "tls.key", key)
	replace(t, r.nodeDir, "tls.crt", cert)
	replace(t, r.nodeDir, "client-ca.crt", clients)
}

func TestServer_ANodeWhoseSignerIssuesItsPairServesItAndTrustsTheSignersPoolAndTheClientCA(t *testing.T) {
	r := newRig(t)
	operator := pkitest.NewCA(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	stranger := pkitest.NewCA(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	r.chosen.Config.Spec.API = &config.API{Listen: "127.0.0.1:0", ClientCA: r.clientCA.Cert, SignerPair: true}
	r.start(t)

	_, err := r.client(t, operator, "naru:admin").Get(r.url("/v1/version"))
	assert.Error(t, err, "until the signer has written its pair and pool every handshake is refused")

	r.writePair(t, r.serverCA, operator.Cert)
	status, _ := r.do(t, r.client(t, operator, "naru:admin"), http.MethodGet, "/v1/version", "")
	assert.Equal(t, http.StatusOK, status, "a client of the signer's pool")
	status, _ = r.do(t, r.client(t, r.clientCA, "naru:admin"), http.MethodGet, "/v1/version", "")
	assert.Equal(t, http.StatusOK, status, "a client of spec.api.clientCA, trusted beside the pool")
	_, err = r.client(t, stranger, "naru:admin").Get(r.url("/v1/version"))
	assert.Error(t, err, "a client of neither")

	renewed := pkitest.NewCA(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	r.writePair(t, renewed, stranger.Cert)
	status, _ = r.do(t, r.clientTrusting(t, renewed, stranger, "naru:admin"), http.MethodGet, "/v1/version", "")
	assert.Equal(t, http.StatusOK, status, "the next handshake presents the new pair and trusts the new pool")
	_, err = r.clientTrusting(t, renewed, operator, "naru:admin").Get(r.url("/v1/version"))
	assert.Error(t, err, "a client the pool no longer holds")
	_, err = r.client(t, r.clientCA, "naru:admin").Get(r.url("/v1/version"))
	assert.Error(t, err, "the old pair is no longer presented")

	require.NoError(t, os.Remove(filepath.Join(r.nodeDir, "tls.crt")))
	require.NoError(t, os.Remove(filepath.Join(r.nodeDir, "tls.key")))
	_, err = r.clientTrusting(t, renewed, stranger, "naru:admin").Get(r.url("/v1/version"))
	assert.Error(t, err, "once the signer removes its revoked pair, every handshake is refused")
}

func TestServer_ANodeThatNamesAPairServesItThoughItsSignerIssuesItsNodeOne(t *testing.T) {
	r := newRig(t)
	r.chosen.Config.Spec.Signer = &config.SignerSection{NodeNames: []string{"127.0.0.1"}}
	r.start(t)
	status, _ := r.do(t, r.admin(t), http.MethodGet, "/v1/version", "")
	assert.Equal(t, http.StatusOK, status, "the pair spec.api names is served, with no signer's files")
}

func TestServer_ANodeAPIOnAHostEnrolledWithOrchTrustsAReSigningHostdStored(t *testing.T) {
	ended := pkitest.NewCA(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	stranger := pkitest.NewCA(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	store := filepath.Join(t.TempDir(), "client-ca.pem")
	serve := func(t *testing.T, storePath string) *rig {
		r := newRig(t)
		r.chosen.Config.Spec.API.ClientCA = ended.Cert
		r.chosen.Config.Spec.API.ClientCAStore = storePath
		r.start(t)
		return r
	}
	r := serve(t, store)
	_, err := r.client(t, ended, "naru:admin").Get(r.url("/v1/version"))
	assert.Error(t, err, "until hostd stores a re-signing, a client of an authority whose certificate ended is refused")

	replace(t, filepath.Dir(store), filepath.Base(store), pkitest.Resign(t, ended, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)).Cert)
	status, _ := r.do(t, r.client(t, ended, "naru:admin"), http.MethodGet, "/v1/version", "")
	assert.Equal(t, http.StatusOK, status, "the next handshake trusts the re-signing hostd stored")
	_, err = r.client(t, stranger, "naru:admin").Get(r.url("/v1/version"))
	assert.Error(t, err, "a client of an authority neither holds")

	unenrolled := serve(t, "")
	_, err = unenrolled.client(t, ended, "naru:admin").Get(unenrolled.url("/v1/version"))
	assert.Error(t, err, "control: a Node API given no store trusts spec.api.clientCA alone, though the file holds the re-signing")
}
