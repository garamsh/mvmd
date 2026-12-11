package apply_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/garamsh/naru/lib/init/apply"
	"github.com/garamsh/naru/lib/init/config"
	"github.com/garamsh/naru/lib/init/pkitest"
)

// A Node whose Machine API and signer share a port still parses, as at a boot, and a call that
// would store that is refused.
func TestApply_RefusesAMachineAPIOnTheSignersPeerPort(t *testing.T) {
	doc := clashDoc(t)
	_, err := config.Parse([]byte(doc))
	require.NoError(t, err, "a stored configuration is not refused at a boot")
	var obj map[string]any
	require.NoError(t, yaml.Load([]byte(doc), &obj))
	r := newRig(t)

	_, err = r.engine.Apply(apply.Request{Config: obj, Mode: apply.Staged})

	var invalid *apply.InvalidError
	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, []string{"spec.orch.machineApiListen"}, invalid.Fields)
}

// clashDoc is a Node that runs the signer and orch, the Machine API on the signer's peer port.
func clashDoc(t *testing.T) string {
	t.Helper()
	ca := pkitest.NewCA(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "root"}}, key)
	require.NoError(t, err)
	block := func(typ string, der []byte) string {
		return pkitest.Indent(string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})), 8)
	}
	cert := pkitest.Indent(ca.Cert, 6)
	return `apiVersion: naru.garam.sh/v1alpha1
kind: NodeConfig
metadata:
  name: node-1
spec:
  dataDisk:
    label: NARUDATA
    mountPoint: /var/lib/naru
  extensions:
    - name: naru-orch
      sha256: ` + strings.Repeat("0123456789abcdef", 4) + `
  signer:
    peerListen: 192.168.0.40:7600
    peerNames: [192.168.0.40]
    bootstrap:
      recoveryPublicKey: '{"x25519":"AA","ed25519":"AA"}'
      rootCSR: |
` + block("CERTIFICATE REQUEST", csr) + `  orch:
    peerURL: https://192.168.0.40:2380
    clientURL: https://192.168.0.40:2379
    initialCluster:
      node-1: https://192.168.0.40:2380
    machineZone: m.example.test
    certificate: |
` + cert + `    ca: |
` + cert + `    revocationPublicKey: |
` + pkitest.Indent(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})), 6) + `    recoveryPublicKey: '{"x25519":"AA","ed25519":"AA"}'
  files:
    - path: /run/naru-orchd/orch.key
      mode: "0600"
      content: not-a-real-key
      owner: {uid: 6002, gid: 6002}
`
}
