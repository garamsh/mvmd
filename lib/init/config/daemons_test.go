package config_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/garamsh/mvmd/lib/init/config"
)

// throwaway returns the PEM of a self-signed certificate, of a PKIX public key and of a
// certificate request, each from a key made for the test.
func throwaway(t *testing.T) (cert, pub, csr string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}}, &key.PublicKey, key)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "root"}}, key)
	require.NoError(t, err)
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return enc("CERTIFICATE", der), enc("PUBLIC KEY", pubDER), enc("CERTIFICATE REQUEST", csrDER)
}

func indent(s string) string {
	return "        " + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n        ") + "\n"
}

// orchDigest is the SHA-256 daemonsDoc gives its naru-orch extension.
const orchDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// daemonsDoc is a Node that runs hostd, the signer and orch, with every section set.
func daemonsDoc(t *testing.T) string {
	cert, pub, csr := throwaway(t)
	return `apiVersion: mvmd.garam.sh/v1alpha1
kind: NodeConfig
metadata:
  name: host-1
spec:
  services:
    - name: mvm-hostd
      binary: /bin/mvm-hostd
      args: ["--listen=0.0.0.0:7443"]
  dataDisk:
    label: NARUDATA
    mountPoint: /var/lib/naru
  extensions:
    - name: naru-orch
      sha256: ` + orchDigest + `
  host:
    region: seoul
    network:
      managementPrefix: 192.168.0.0/24
      egressInterface: eth0
      lanInterface: eth1
      tunnelPort: 51821
    orch:
      url: https://192.168.0.40:7500
      caSHA256: abababababababababababababababababababababababababababababababab
      enrollKey: enroll-secret
  signer:
    peerListen: 192.168.0.40:7600
    peerNames: [192.168.0.40]
    bootstrap:
      recoveryPublicKey: '{"x25519":"AA","ed25519":"AA"}'
      rootCSR: |
` + indent(csr) + `  orch:
    peerURL: https://192.168.0.40:2380
    clientURL: https://192.168.0.40:2379
    initialCluster:
      host-1: https://192.168.0.40:2380
      host-2: https://192.168.0.41:2380
    sans: [192.168.0.40, 127.0.0.1]
    certificate: |
` + indent(cert) + `    ca: |
` + indent(cert) + `    hostCA: |
` + indent(cert) + `    revocationPublicKey: |
` + indent(pub) + `    recoveryPublicKey: '{"x25519":"AA","ed25519":"AA"}'
  metrics:
    listen: 192.168.0.40
  files:
    - path: /run/mvm-orchd/orch.key
      mode: "0600"
      content: not-a-real-key
      owner: {uid: 6002, gid: 6002}
`
}

func service(t *testing.T, cfg config.NodeConfig, name string) config.Service {
	t.Helper()
	for _, s := range cfg.Spec.Services {
		if s.Name == name {
			return s
		}
	}
	require.Failf(t, "no such service", "no service named %s in %v", name, cfg.Spec.Services)
	return config.Service{}
}

func file(t *testing.T, cfg config.NodeConfig, path string) config.File {
	t.Helper()
	for _, f := range cfg.Spec.Files {
		if f.Path == path {
			return f
		}
	}
	require.Failf(t, "no such file", "no file at %s", path)
	return config.File{}
}

func TestParse_SectionsBecomeServicesAndFlags(t *testing.T) {
	cfg, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)

	hostd := service(t, cfg, "mvm-hostd")
	assert.Equal(t, []string{
		"--listen=0.0.0.0:7443", "--signer-node=host-1", "--management-prefix=192.168.0.0/24",
		"--tunnel-port=51821", "--tunnel-key=/var/lib/naru/hostd/wg.key", "--networks-state=/var/lib/naru/hostd/networks.json", "--egress-interface=eth0", "--lan-interface=eth1",
		"--orch-url=https://192.168.0.40:7500", "--orch-ca-sha256=abababababababababababababababababababababababababababababababab", "--enroll-key-file=/run/mvm-hostd/enroll.key",
		"--client-ca-store=/var/lib/naru/hostd/client-ca.pem", "--leader-token-file=/var/lib/naru/hostd/leader-token", "--metrics-addr=192.168.0.40:9101",
	}, hostd.Args)
	enroll := file(t, cfg, "/run/mvm-hostd/enroll.key")
	assert.Equal(t, "enroll-secret", enroll.Content)
	assert.Equal(t, "0600", enroll.Mode, "the enrollment key is hostd's alone")
	assert.Nil(t, enroll.Owner, "hostd runs as root")
	assert.Equal(t, []string{"mvm-hostd"}, enroll.Restart)

	signer := service(t, cfg, "mvm-signer")
	assert.Equal(t, "/usr/lib/naru/extensions/naru-orch/bin/mvm-signer", signer.Binary)
	assert.Equal(t, &config.User{UID: 6001, GID: 6001}, signer.User)
	assert.Equal(t, []config.Dir{
		{Path: "/var/lib/naru/signer", Mode: "0700", UID: 6001, GID: 6001},
		{Path: "/run/mvm-signer", Mode: "0750", UID: 6001, GID: 6001},
	}, signer.Dirs, "the directory of the keys is 0700 and the signer's")
	assert.Equal(t, []string{
		"serve", "--dir=/var/lib/naru/signer", "--socket=/run/mvm-signer/signer.sock", "--socket-mode=0660",
		"--peer-listen=192.168.0.40:7600", "--peer-name=192.168.0.40", "--metrics-addr=192.168.0.40:9103",
	}, signer.Args)
	require.Len(t, signer.Setup, 1)
	assert.Equal(t, []string{"/var/lib/naru/signer/recovery-public.json"}, signer.Setup[0].Unless)
	assert.Equal(t, "init", signer.Setup[0].Args[0])

	orch := service(t, cfg, "mvm-orchd")
	assert.Equal(t, "/usr/lib/naru/extensions/naru-orch/bin/mvm-orchd", orch.Binary, "orch runs from the extension")
	assert.Equal(t, &config.User{UID: 6002, GID: 6002, Groups: []uint32{6001}}, orch.User, "orch's group is its own; the signer's group is the only one it joins")
	assert.NotContains(t, orch.User.Groups, uint32(0))
	assert.Equal(t, []config.Dir{{Path: "/var/lib/naru/orch", Mode: "0700", UID: 6002, GID: 6002}}, orch.Dirs)
	for _, want := range []string{
		"--name=host-1", "--initial-cluster=host-1=https://192.168.0.40:2380,host-2=https://192.168.0.41:2380",
		"--initial-cluster-state=new", "--listen=0.0.0.0:7500",
		"--key=/run/mvm-orchd/orch.key", "--signer-socket=/run/mvm-signer/signer.sock",
		"--renewed-cert=/var/lib/naru/orch/renewed/orch.crt", "--ca-store=/var/lib/naru/orch/renewed/ca-store.pem",
		"--recovery-public-key=/run/mvm-orchd/recovery.pub", "--metrics-addr=192.168.0.40:9102",
		"--host-client-cert=/run/mvm-orchd/orch.crt", "--host-client-key=/run/mvm-orchd/orch.key", "--host-ca=/run/mvm-orchd/host-ca.crt",
	} {
		assert.Contains(t, orch.Args, want)
	}
	assert.Equal(t, []string{"mvm-orchd"}, file(t, cfg, config.OrchHostCAFile).Restart, "a changed host authority restarts orch")
	assert.Equal(t, []string{"/run/mvm-orchd/orch.key"}, orch.RestartOnChange)

	assert.Equal(t, []string{"mvm-hostd", "mvm-signer", "mvm-orchd"}, []string{cfg.Spec.Services[0].Name, cfg.Spec.Services[1].Name, cfg.Spec.Services[2].Name})
	assert.Equal(t, "192.168.0.40:9100", cfg.Spec.MetricsAddr())
	assert.Equal(t, &config.Owner{UID: 6002, GID: 6002}, file(t, cfg, config.OrchKeyFile).Owner)
	assert.Equal(t, []string{"mvm-orchd"}, file(t, cfg, "/run/mvm-orchd/orch.crt").Restart)
	file(t, cfg, "/run/mvm-orchd/ca.crt")
	file(t, cfg, "/run/mvm-orchd/revocation.pub")
	file(t, cfg, "/run/mvm-orchd/recovery.pub")
	file(t, cfg, "/run/mvm-signer/recovery.pub")
	assert.Contains(t, file(t, cfg, "/run/mvm-signer/root.csr").Content, "CERTIFICATE REQUEST")
}

func TestParse_DerivedConfigurationParsesToItself(t *testing.T) {
	// A stored configuration is the dump of a parse, and comes back through Parse.
	first, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)
	dumped, err := yaml.Dump(first)
	require.NoError(t, err)

	second, err := config.Parse(dumped)
	require.NoError(t, err)

	again, err := yaml.Dump(second)
	require.NoError(t, err)
	assert.Equal(t, string(dumped), string(again), "the flags and files are not added twice")
}

func TestParse_DerivedPartsFollowTheirSections(t *testing.T) {
	first, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)
	dumped, err := yaml.Dump(first)
	require.NoError(t, err)

	// A patch that removes the sections is applied to the stored document, which still holds what they derived.
	var doc map[string]any
	require.NoError(t, yaml.Load(dumped, &doc))
	spec := doc["spec"].(map[string]any)
	delete(spec, "orch")
	delete(spec, "signer")
	delete(spec, "metrics")
	delete(spec["host"].(map[string]any), "network")
	delete(spec["host"].(map[string]any), "orch")
	rest, err := yaml.Dump(doc)
	require.NoError(t, err)

	cfg, err := config.Parse(rest)
	require.NoError(t, err)

	assert.Equal(t, []string{"mvm-hostd"}, []string{cfg.Spec.Services[0].Name})
	assert.Len(t, cfg.Spec.Services, 1)
	assert.Equal(t, []string{"--listen=0.0.0.0:7443"}, cfg.Spec.Services[0].Args, "the flags init wrote go with their sections")
	for _, f := range cfg.Spec.Files {
		assert.NotContains(t, f.Path, "/run/mvm-hostd/enroll.key")
		assert.NotContains(t, f.Path, "/run/mvm-signer/")
		assert.NotContains(t, f.Path, "/run/mvm-orchd/orch.crt")
		assert.NotContains(t, f.Path, config.OrchHostCAFile)
	}
}

func TestParse_WithoutSectionsAddsNothing(t *testing.T) {
	cfg, err := config.Parse([]byte(valid))
	require.NoError(t, err)
	assert.Len(t, cfg.Spec.Services, 2)
	assert.Len(t, cfg.Spec.Files, 2)
	assert.Empty(t, cfg.Spec.MetricsAddr())
}

func TestParse_OrchWithoutBootstrapOrOptionalFields(t *testing.T) {
	doc := daemonsDoc(t)
	doc = strings.Replace(doc, "    bootstrap:\n", "    nobootstrap:\n", 1)
	_, err := config.Parse([]byte(doc))
	require.Error(t, err, "the control: a misspelt field is refused")

	cfg, err := config.Parse([]byte(removeBlock(t, daemonsDoc(t), "    bootstrap:\n", "  orch:\n    peerURL")))
	require.NoError(t, err)
	assert.Empty(t, service(t, cfg, "mvm-signer").Setup, "a signer with no bootstrap has no setup")
	assert.NotContains(t, filePaths(cfg), "/run/mvm-signer/root.csr")
}

func TestParse_OrchWithoutAHostAuthorityPresentsItsOwnPairAndTrustsItsAuthority(t *testing.T) {
	doc := daemonsDoc(t)
	i := strings.Index(doc, "    hostCA: |\n")
	j := strings.Index(doc, "    revocationPublicKey:")
	require.True(t, i >= 0 && j > i)
	cfg, err := config.Parse([]byte(doc[:i] + doc[j:]))
	require.NoError(t, err)
	args := service(t, cfg, "mvm-orchd").Args
	assert.Contains(t, args, "--host-client-cert=/run/mvm-orchd/orch.crt")
	assert.Contains(t, args, "--host-client-key=/run/mvm-orchd/orch.key")
	for _, a := range args {
		assert.NotContains(t, a, "--host-ca", "orchd's --host-ca defaults to --ca")
	}
	assert.NotContains(t, filePaths(cfg), config.OrchHostCAFile)
}

func filePaths(cfg config.NodeConfig) []string {
	var out []string
	for _, f := range cfg.Spec.Files {
		out = append(out, f.Path)
	}
	return out
}

// removeBlock returns doc without the lines from the one that starts with from up to the one that starts with to.
func removeBlock(t *testing.T, doc, from, to string) string {
	t.Helper()
	i := strings.Index(doc, from)
	j := strings.Index(doc, to)
	require.True(t, i >= 0 && j > i)
	return doc[:i] + doc[j:]
}

func TestParse_DaemonSectionsRefuse(t *testing.T) {
	tests := []struct{ name, from, to, field string }{
		{"management prefix not a prefix", "managementPrefix: 192.168.0.0/24", "managementPrefix: nope", "spec.host.network.managementPrefix"},
		{"management prefix with host bits", "managementPrefix: 192.168.0.0/24", "managementPrefix: 192.168.0.1/24", "spec.host.network.managementPrefix"},
		{"egress interface too long", "egressInterface: eth0", "egressInterface: abcdefghijklmnopq", "spec.host.network.egressInterface"},
		{"tunnel port out of range", "tunnelPort: 51821", "tunnelPort: 70000", "spec.host.network.tunnelPort"},
		{"LAN interface without a management prefix", "managementPrefix: 192.168.0.0/24\n      egressInterface: eth0\n      ", "", "spec.host.network.managementPrefix"},
		{"LAN interface with a slash", "lanInterface: eth1", "lanInterface: eth/1", "spec.host.network.lanInterface"},
		{"unknown network field", "egressInterface: eth0", "egressInterface: eth0\n      mtu: 1400", "spec.host.network.mtu"},
		{"host addresses are no longer a field", "egressInterface: eth0", "egressInterface: eth0\n      hostAddrs: [192.168.0.40]", "spec.host.network.hostAddrs"},
		{"peer names without peer listener", "    peerListen: 192.168.0.40:7600\n", "", "spec.signer.peerNames"},
		{"peer listener without names", "peerNames: [192.168.0.40]", "peerNames: []", "spec.signer.peerNames"},
		{"peer listener not an address", "peerListen: 192.168.0.40:7600", "peerListen: nope", "spec.signer.peerListen"},
		{"recovery key not JSON", `recoveryPublicKey: '{"x25519":"AA","ed25519":"AA"}'` + "\n      rootCSR", "recoveryPublicKey: nope\n      rootCSR", "spec.signer.bootstrap.recoveryPublicKey"},
		{"root request of another type", "-----BEGIN CERTIFICATE REQUEST-----", "-----BEGIN CERTIFICATE-----", "spec.signer.bootstrap.rootCSR"},
		{"orch peer URL not https", "peerURL: https://192.168.0.40:2380", "peerURL: http://192.168.0.40:2380", "spec.orch.peerURL"},
		{"orch cluster lacks this member", "      host-1: https://192.168.0.40:2380\n", "", "spec.orch.initialCluster"},
		{"orch cluster state", "sans:", "initialClusterState: old\n    sans:", "spec.orch.initialClusterState"},
		{"orch listen", "sans:", "listen: nope\n    sans:", "spec.orch.listen"},
		{"orch machine API listen", "sans:", "machineApiListen: nope\n    sans:", "spec.orch.machineApiListen"},
		{"orch machine zone", "sans:", "machineZone: M_Example\n    sans:", "spec.orch.machineZone"},
		{"orch certificate not PEM", "    certificate: |\n        -----BEGIN CERTIFICATE-----", "    certificate: |\n        -----BEGIN NOTHING-----", "spec.orch.certificate"},
		{"orch host authority not PEM", "    hostCA: |\n        -----BEGIN CERTIFICATE-----", "    hostCA: |\n        -----BEGIN NOTHING-----", "spec.orch.hostCA"},
		{"orch name", "sans:", "name: Bad_Name\n    sans:", "spec.orch.name"},
		{"metrics listen not an address", "listen: 192.168.0.40\n  files", "listen: example.com\n  files", "spec.metrics.listen"},
		{"orch key file owned by root", "owner: {uid: 6002, gid: 6002}", "owner: {uid: 0, gid: 0}", "spec.files[0].owner"},
		{"orch key file readable by others", `mode: "0600"`, `mode: "0644"`, "spec.files[0].mode"},
		{"orch key file missing", "    - path: /run/mvm-orchd/orch.key", "    - path: /run/mvm-orchd/other.key", "spec.orch"},
		{"hostd flag given bare", `args: ["--listen=0.0.0.0:7443"]`, `args: ["--listen=0.0.0.0:7443", "--management-prefix"]`, "spec.services[0].args"},
		{"service user is root", "binary: /bin/mvm-hostd", "binary: /bin/mvm-hostd\n      user: {uid: 0, gid: 0}", "spec.services[0].user"},
		{"service dir relative", "binary: /bin/mvm-hostd", "binary: /bin/mvm-hostd\n      dirs: [{path: rel}]", "spec.services[0].dirs[0].path"},
		{"service dir mode", "binary: /bin/mvm-hostd", "binary: /bin/mvm-hostd\n      dirs: [{path: /var/lib/x, mode: '0999'}]", "spec.services[0].dirs[0].mode"},
		{"service setup without args", "binary: /bin/mvm-hostd", "binary: /bin/mvm-hostd\n      setup: [{unless: [/run/x]}]", "spec.services[0].setup[0].args"},
		{"service setup unless relative", "binary: /bin/mvm-hostd", "binary: /bin/mvm-hostd\n      setup: [{args: [x], unless: [rel]}]", "spec.services[0].setup[0].unless[0]"},
		{"hostd orch url not https", "url: https://192.168.0.40:7500", "url: http://192.168.0.40:7500", "spec.host.orch.url"},
		{"hostd orch digest short", "caSHA256: abababababababababababababababababababababababababababababababab", "caSHA256: abcd", "spec.host.orch.caSHA256"},
		{"hostd orch digest not hex", "caSHA256: abababababababababababababababababababababababababababababababab", "caSHA256: zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "spec.host.orch.caSHA256"},
		{"hostd orch key empty", "enrollKey: enroll-secret", "enrollKey: ''", "spec.host.orch.enrollKey"},
		{"hostd orch flag given bare", `args: ["--listen=0.0.0.0:7443"]`, `args: ["--listen=0.0.0.0:7443", "--orch-url"]`, "spec.services[0].args"},
		{"signer replica beside bootstrap", "    bootstrap:\n", "    replica: {}\n    bootstrap:\n", "spec.signer.replica"},
	}
	doc := daemonsDoc(t)
	_, err := config.Parse([]byte(doc))
	require.NoError(t, err, "the control: the document the cases change is accepted")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Contains(t, doc, tt.from)
			_, err := config.Parse([]byte(strings.Replace(doc, tt.from, tt.to, 1)))
			require.Error(t, err)
			assert.Contains(t, fields(t, err), tt.field)
		})
	}
}

func TestParse_OrchNeedsTheSignerAndHostNetworkNeedsHostd(t *testing.T) {
	doc := daemonsDoc(t)
	_, err := config.Parse([]byte(removeBlock(t, doc, "  signer:\n", "  orch:\n    peerURL")))
	require.Error(t, err)
	assert.Contains(t, fields(t, err), "spec.orch")

	noHostd := strings.Replace(doc, "    - name: mvm-hostd\n      binary: /bin/mvm-hostd\n      args: [\"--listen=0.0.0.0:7443\"]\n", "    - name: other\n      binary: /bin/other\n", 1)
	_, err = config.Parse([]byte(noHostd))
	require.Error(t, err)
	assert.Contains(t, fields(t, err), "spec.host.network")
}

func TestService_EqualSeesUserDirsAndSetup(t *testing.T) {
	base := config.Service{Name: "a", Binary: "/bin/a", User: &config.User{UID: 1, GID: 1}, Dirs: []config.Dir{{Path: "/x", Mode: "0700"}}, Setup: []config.Setup{{Args: []string{"init"}, Unless: []string{"/y"}}}}
	same := config.Service{Name: "a", Binary: "/bin/a", User: &config.User{UID: 1, GID: 1}, Dirs: []config.Dir{{Path: "/x", Mode: "0700"}}, Setup: []config.Setup{{Args: []string{"init"}, Unless: []string{"/y"}}}}
	assert.True(t, base.Equal(same))

	for name, change := range map[string]func(*config.Service){
		"user":        func(s *config.Service) { s.User = &config.User{UID: 2, GID: 1} },
		"no user":     func(s *config.Service) { s.User = nil },
		"groups":      func(s *config.Service) { s.User = &config.User{UID: 1, GID: 1, Groups: []uint32{5}} },
		"dir mode":    func(s *config.Service) { s.Dirs = []config.Dir{{Path: "/x", Mode: "0755"}} },
		"dir owner":   func(s *config.Service) { s.Dirs = []config.Dir{{Path: "/x", Mode: "0700", UID: 3}} },
		"setup args":  func(s *config.Service) { s.Setup = []config.Setup{{Args: []string{"other"}, Unless: []string{"/y"}}} },
		"setup unles": func(s *config.Service) { s.Setup = []config.Setup{{Args: []string{"init"}, Unless: []string{"/z"}}} },
		"setup step":  func(s *config.Service) { s.Setup = append(s.Setup, config.Setup{Args: []string{"join"}}) },
		"no setup":    func(s *config.Service) { s.Setup = nil },
	} {
		t.Run(name, func(t *testing.T) {
			other := same
			change(&other)
			assert.False(t, base.Equal(other), "a service that differs in %s is not equal, so an apply restarts it", name)
		})
	}
}

// replicaDoc is daemonsDoc with a signer that is a replica, which holds no bootstrap.
func replicaDoc(t *testing.T, join bool) string {
	cert, _, _ := throwaway(t)
	doc := removeBlock(t, daemonsDoc(t), "    bootstrap:\n", "  orch:\n    peerURL")
	doc = strings.Replace(doc, "    peerNames: [192.168.0.40]\n", "    peerNames: [192.168.0.40]\n    replica:\n", 1)
	if !join {
		return strings.Replace(doc, "    replica:\n", "    replica: {}\n", 1)
	}
	return strings.Replace(doc, "    replica:\n", `    replica:
      join:
        peer: 192.168.0.41:7600
        authorisation: '{"signed":"request"}'
        peerCA: |
`+strings.ReplaceAll(indent(cert), "        ", "          "), 1)
}

func TestParse_ASignerReplicaMakesItsJoinKeyAtFirstStartAndJoinsOnlyOnceAuthorised(t *testing.T) {
	const authorities = "/var/lib/naru/signer/recovery-public.json"

	first, err := config.Parse([]byte(replicaDoc(t, false)))
	require.NoError(t, err)
	svc := service(t, first, "mvm-signer")
	require.Len(t, svc.Setup, 1, "before root authorises the key there is nothing to join with")
	assert.Equal(t, []string{"join-key", "--dir=/var/lib/naru/signer", "--out=/run/mvm-signer/join.pub"}, svc.Setup[0].Args)
	assert.Equal(t, []string{"/var/lib/naru/signer/join.key", authorities}, svc.Setup[0].Unless, "neither again nor once the directory holds authorities")
	assert.NotContains(t, filePaths(first), "/run/mvm-signer/replica.authorisation")

	second, err := config.Parse([]byte(replicaDoc(t, true)))
	require.NoError(t, err)
	svc = service(t, second, "mvm-signer")
	require.Len(t, svc.Setup, 2)
	assert.Equal(t, "join-key", svc.Setup[0].Args[0], "the key is made before the join reads it")
	assert.Equal(t, []string{
		"join", "--dir=/var/lib/naru/signer", "--host-id=host-1", "--peer=https://192.168.0.41:7600",
		"--peer-ca=/run/mvm-signer/peer-ca.crt", "--authorisation=/run/mvm-signer/replica.authorisation",
	}, svc.Setup[1].Args, "the host ID is the Node's name")
	assert.Equal(t, []string{authorities}, svc.Setup[1].Unless, "join does not run again once the directory holds authorities")
	assert.JSONEq(t, `{"signed":"request"}`, file(t, second, "/run/mvm-signer/replica.authorisation").Content)
	assert.Contains(t, file(t, second, "/run/mvm-signer/peer-ca.crt").Content, "BEGIN CERTIFICATE")
	assert.NotContains(t, filePaths(second), "/run/mvm-signer/root.csr")
}

// restoreDoc is daemonsDoc with a signer that restores itself from a bundle, which holds no bootstrap.
func restoreDoc(t *testing.T) string {
	doc := removeBlock(t, daemonsDoc(t), "    bootstrap:\n", "  orch:\n    peerURL")
	return strings.Replace(doc, "    peerNames: [192.168.0.40]\n", `    peerNames: [192.168.0.40]
    restore:
      bundle: c2VhbGVkLWJ1bmRsZQ==
      authorisation: '{"signed":"restore"}'
      recoveryKey: /run/harness/recovery.key
      passphraseFile: /run/harness/recovery.pass
`, 1)
}

func TestParse_ASignerRestoreRestoresTheBlankDirectoryBeforeServeForThisNodesName(t *testing.T) {
	cfg, err := config.Parse([]byte(restoreDoc(t)))
	require.NoError(t, err)
	svc := service(t, cfg, "mvm-signer")
	require.Len(t, svc.Setup, 1)
	assert.Equal(t, []string{
		"restore", "--dir=/var/lib/naru/signer", "--host-id=host-1", "--bundle=/run/mvm-signer/restore.bundle",
		"--authorisation=/run/mvm-signer/restore.authorisation", "--recovery-key=/run/harness/recovery.key", "--passphrase-file=/run/harness/recovery.pass",
	}, svc.Setup[0].Args, "the host ID root's request must name is the Node's name")
	assert.Equal(t, []string{"/var/lib/naru/signer/recovery-public.json"}, svc.Setup[0].Unless, "it does not run once the directory holds authorities")
	assert.Equal(t, "c2VhbGVkLWJ1bmRsZQ==", file(t, cfg, "/run/mvm-signer/restore.bundle").Content)
	assert.JSONEq(t, `{"signed":"restore"}`, file(t, cfg, "/run/mvm-signer/restore.authorisation").Content)
	assert.Equal(t, "serve", svc.Args[0])
}

func TestParse_HostdIsToldItRunsTheSignerAndWhereItsRestoreIs(t *testing.T) {
	hostdArgs := func(doc string) []string {
		t.Helper()
		cfg, err := config.Parse([]byte(doc))
		require.NoError(t, err)
		dumped, err := yaml.Dump(cfg)
		require.NoError(t, err)
		again, err := config.Parse(dumped)
		require.NoError(t, err)
		args := service(t, again, "mvm-hostd").Args
		assert.Equal(t, service(t, cfg, "mvm-hostd").Args, args, "a stored configuration parses to the same flags")
		return args
	}

	restore := hostdArgs(restoreDoc(t))
	assert.Contains(t, restore, "--signer-node=host-1", "the metadata.name a restore authorisation names")
	assert.Contains(t, restore, "--signer-restore="+config.SignerRestoreAuthorisationFile, "the file mvm-signer restore reads")
	assert.Contains(t, restore, "--signer-restore-bundle="+config.SignerRestoreBundleFile, "the bundle whose SHA-256 the authorisation must name")

	plain := hostdArgs(daemonsDoc(t))
	assert.Contains(t, plain, "--signer-node=host-1", "a signer host without a restore")
	assert.NotContains(t, strings.Join(plain, " "), "--signer-restore")

	none := hostdArgs(strings.Replace(valid, "  services:\n", "  services:\n    - name: mvm-hostd\n      binary: /bin/mvm-hostd\n      args: [\"--signer-node=true\", \"--signer-restore=/x\", \"--signer-restore-bundle=/y\"]\n", 1))
	assert.NotContains(t, strings.Join(none, " "), "--signer-", "a host without spec.signer: the flags a service entry sets are init's")
}

func TestParse_ASignerRestoreRefuses(t *testing.T) {
	doc := restoreDoc(t)
	_, err := config.Parse([]byte(doc))
	require.NoError(t, err, "the control: the document the cases change is accepted")
	for name, c := range map[string]struct{ from, to, field string }{
		"a bundle that is not base64": {"bundle: c2VhbGVkLWJ1bmRsZQ==", "bundle: '***'", "spec.signer.restore.bundle"},
		"no bundle":                   {"bundle: c2VhbGVkLWJ1bmRsZQ==", "bundle: ''", "spec.signer.restore.bundle"},
		"no authorisation":            {`authorisation: '{"signed":"restore"}'`, "authorisation: ''", "spec.signer.restore.authorisation"},
		"a relative recovery key":     {"recoveryKey: /run/harness/recovery.key", "recoveryKey: recovery.key", "spec.signer.restore.recoveryKey"},
		"an unclean passphrase path":  {"passphraseFile: /run/harness/recovery.pass", "passphraseFile: /run/harness/../recovery.pass", "spec.signer.restore.passphraseFile"},
		"a restore beside a replica":  {"    restore:\n", "    replica: {}\n    restore:\n", "spec.signer.restore"},
	} {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, doc, c.from)
			_, err := config.Parse([]byte(strings.Replace(doc, c.from, c.to, 1)))
			require.Error(t, err)
			assert.Contains(t, fields(t, err), c.field)
		})
	}
	_, err = config.Parse([]byte(strings.Replace(daemonsDoc(t), "    bootstrap:\n", "    restore: {bundle: c2VhbGVk, authorisation: x, recoveryKey: /k, passphraseFile: /p}\n    bootstrap:\n", 1)))
	require.Error(t, err)
	assert.Contains(t, fields(t, err), "spec.signer.restore", "a restore beside a bootstrap")
}

func TestParse_ASignerReplicaJoinRefuses(t *testing.T) {
	doc := replicaDoc(t, true)
	_, err := config.Parse([]byte(doc))
	require.NoError(t, err, "the control: the document the cases change is accepted")
	for name, c := range map[string]struct{ from, to, field string }{
		"peer without a port":  {"peer: 192.168.0.41:7600", "peer: 192.168.0.41", "spec.signer.replica.join.peer"},
		"peer with a bad port": {"peer: 192.168.0.41:7600", "peer: 192.168.0.41:99999", "spec.signer.replica.join.peer"},
		"no authorisation":     {`authorisation: '{"signed":"request"}'`, "authorisation: ''", "spec.signer.replica.join.authorisation"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := config.Parse([]byte(strings.Replace(doc, c.from, c.to, 1)))
			require.Error(t, err)
			assert.Contains(t, fields(t, err), c.field)
		})
	}
}

func TestParse_ADerivedReplicaConfigurationParsesToItself(t *testing.T) {
	first, err := config.Parse([]byte(replicaDoc(t, true)))
	require.NoError(t, err)
	dumped, err := yaml.Dump(first)
	require.NoError(t, err)

	second, err := config.Parse(dumped)
	require.NoError(t, err)

	again, err := yaml.Dump(second)
	require.NoError(t, err)
	assert.Equal(t, string(dumped), string(again))
}

func TestParse_OrchRestoreGivesOrchdItsRestoreFlagAndNothingElseDoes(t *testing.T) {
	plain, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)
	assert.NotContains(t, service(t, plain, "mvm-orchd").Args, "--restore", "restore is off unless asked for")

	doc := strings.Replace(daemonsDoc(t), "  orch:\n    peerURL", "  orch:\n    restore: true\n    peerURL", 1)
	cfg, err := config.Parse([]byte(doc))
	require.NoError(t, err)
	assert.Contains(t, service(t, cfg, "mvm-orchd").Args, "--restore")
	assert.NotContains(t, service(t, cfg, "mvm-signer").Args, "--restore")

	_, err = config.Parse([]byte(strings.Replace(doc, "restore: true", "restore: maybe", 1)))
	require.Error(t, err, "restore is a boolean")
}

func TestParse_OrchMachineZoneGivesOrchdTheMachineAPIOnPort7600(t *testing.T) {
	plain, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)
	assert.NotContains(t, strings.Join(service(t, plain, "mvm-orchd").Args, " "), "--machine-", "no zone serves no Machine API")

	doc := strings.Replace(daemonsDoc(t), "  orch:\n    peerURL", "  orch:\n    machineZone: m.example.test\n    peerURL", 1)
	cfg, err := config.Parse([]byte(doc))
	require.NoError(t, err)
	args := service(t, cfg, "mvm-orchd").Args
	assert.Contains(t, args, "--machine-zone=m.example.test")
	assert.Contains(t, args, "--machine-api-addr=0.0.0.0:7600", "the default address")

	doc = strings.Replace(doc, "machineZone: m.example.test", "machineZone: m.example.test\n    machineApiListen: 192.168.0.40:7600", 1)
	cfg, err = config.Parse([]byte(doc))
	require.NoError(t, err)
	assert.Contains(t, service(t, cfg, "mvm-orchd").Args, "--machine-api-addr=192.168.0.40:7600")
}

func TestParse_OrchDepartAfterAndHousekeepingIntervalGiveOrchdItsFlagsAndAreDurations(t *testing.T) {
	plain, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)
	for _, f := range []string{"--depart-after=", "--housekeeping-interval="} {
		assert.NotContains(t, strings.Join(service(t, plain, "mvm-orchd").Args, " "), f, "orch's own defaults apply unless asked for")
	}

	doc := strings.Replace(daemonsDoc(t), "  orch:\n    peerURL", "  orch:\n    departAfter: 20s\n    housekeepingInterval: 5s\n    peerURL", 1)
	cfg, err := config.Parse([]byte(doc))
	require.NoError(t, err)
	assert.Contains(t, service(t, cfg, "mvm-orchd").Args, "--depart-after=20s")
	assert.Contains(t, service(t, cfg, "mvm-orchd").Args, "--housekeeping-interval=5s")

	for _, bad := range []string{"departAfter: soon", "departAfter: -5s", "housekeepingInterval: 0s"} {
		_, err = config.Parse([]byte(strings.Replace(doc, "departAfter: 20s", bad, 1)))
		if strings.HasPrefix(bad, "housekeeping") {
			_, err = config.Parse([]byte(strings.Replace(doc, "housekeepingInterval: 5s", bad, 1)))
		}
		require.Error(t, err, bad)
	}
}

func TestParse_OrchEtcdQuotaAndCompactionRetentionGiveOrchdItsFlags(t *testing.T) {
	plain, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)
	assert.NotContains(t, strings.Join(service(t, plain, "mvm-orchd").Args, " "), "--etcd-", "orch derives both unless asked")

	doc := strings.Replace(daemonsDoc(t), "  orch:\n    peerURL", "  orch:\n    etcdQuotaBytes: 33554432\n    etcdCompactionRetention: 1m\n    peerURL", 1)
	cfg, err := config.Parse([]byte(doc))
	require.NoError(t, err)
	assert.Contains(t, service(t, cfg, "mvm-orchd").Args, "--etcd-quota-bytes=33554432")
	assert.Contains(t, service(t, cfg, "mvm-orchd").Args, "--etcd-compaction-retention=1m")

	for _, bad := range []string{"etcdQuotaBytes: -1", "etcdCompactionRetention: soon"} {
		key := strings.SplitN(bad, ":", 2)[0]
		old := map[string]string{"etcdQuotaBytes": "etcdQuotaBytes: 33554432", "etcdCompactionRetention": "etcdCompactionRetention: 1m"}[key]
		_, err = config.Parse([]byte(strings.Replace(doc, old, bad, 1)))
		require.Error(t, err, bad)
	}
}

func TestParse_OrchBootSetFieldsGiveOrchdItsFlagsAndAreValidated(t *testing.T) {
	plain, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)
	for _, f := range []string{"--boot-set-store=", "--boot-set-trust-root=", "--boot-set-identity=", "--boot-set-issuer="} {
		assert.NotContains(t, strings.Join(service(t, plain, "mvm-orchd").Args, " "), f, "orchd's own defaults apply unless asked for")
	}

	doc := strings.Replace(daemonsDoc(t), "  orch:\n    peerURL", "  orch:\n    bootSetStore: https://releases.example.com\n    bootSetIdentity: https://github.com/example/repo/.github/workflows/release.yml@refs/tags/{version}\n    bootSetIssuer: https://token.actions.githubusercontent.com\n    peerURL", 1)
	cfg, err := config.Parse([]byte(doc))
	require.NoError(t, err)
	assert.Contains(t, service(t, cfg, "mvm-orchd").Args, "--boot-set-store=https://releases.example.com")
	assert.Contains(t, service(t, cfg, "mvm-orchd").Args, "--boot-set-identity=https://github.com/example/repo/.github/workflows/release.yml@refs/tags/{version}")
	assert.Contains(t, service(t, cfg, "mvm-orchd").Args, "--boot-set-issuer=https://token.actions.githubusercontent.com")

	trustRoot := `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`
	docWithRoot := strings.Replace(doc, "    bootSetStore:", "    bootSetTrustRoot: '"+trustRoot+"'\n    bootSetStore:", 1)
	cfg2, err := config.Parse([]byte(docWithRoot))
	require.NoError(t, err)
	assert.Contains(t, service(t, cfg2, "mvm-orchd").Args, "--boot-set-trust-root="+config.OrchBootSetTrustRootFile)
	rootFile := file(t, cfg2, config.OrchBootSetTrustRootFile)
	assert.Equal(t, trustRoot, rootFile.Content)

	docPrefix := strings.Replace(daemonsDoc(t), "  orch:\n    peerURL", "  orch:\n    bootSetIdentity: 'https://github.com/example/repo/*'\n    peerURL", 1)
	_, err = config.Parse([]byte(docPrefix))
	require.NoError(t, err, "a prefix identity of at least https://github.com/<owner>/<repo>/ is accepted")

	for name, bad := range map[string]string{
		"ftp store":             strings.Replace(doc, "https://releases.example.com", "ftp://releases.example.com", 1),
		"bare * identity":       strings.Replace(doc, "bootSetIdentity: https://github.com/example/repo/.github/workflows/release.yml@refs/tags/{version}", "bootSetIdentity: '*'", 1),
		"short prefix identity": strings.Replace(doc, "bootSetIdentity: https://github.com/example/repo/.github/workflows/release.yml@refs/tags/{version}", "bootSetIdentity: 'https://github.com/example/*'", 1),
		"http issuer":           strings.Replace(doc, "bootSetIssuer: https://token.actions.githubusercontent.com", "bootSetIssuer: http://token.actions.githubusercontent.com", 1),
		"trust root not JSON":   strings.Replace(docWithRoot, trustRoot, "not-json", 1),
		"identity mid-star":     strings.Replace(doc, "bootSetIdentity: https://github.com/example/repo/.github/workflows/release.yml@refs/tags/{version}", "bootSetIdentity: 'https://github.com/*/repo/workflow.yml'", 1),
	} {
		_, err = config.Parse([]byte(bad))
		require.Error(t, err, name)
	}
}

// joining is the daemons document with orch joining a running member instead of starting a cluster.
func joining(t *testing.T, extra string) string {
	t.Helper()
	doc := daemonsDoc(t)
	cluster := "    initialCluster:\n      host-1: https://192.168.0.40:2380\n      host-2: https://192.168.0.41:2380\n"
	require.Contains(t, doc, cluster)
	return strings.Replace(doc, cluster, "    join: https://192.168.0.41:2379\n"+extra, 1)
}

func TestParse_OrchJoinGivesOrchdItsJoinFlagAndTheExistingState(t *testing.T) {
	cfg, err := config.Parse([]byte(joining(t, "")))
	require.NoError(t, err)

	args := service(t, cfg, "mvm-orchd").Args
	assert.Contains(t, args, "--join=https://192.168.0.41:2379")
	assert.Contains(t, args, "--initial-cluster-state=existing", "a member that joins is an existing member's, whatever the state says")
	for _, a := range args {
		assert.NotContains(t, a, "--initial-cluster=", "orchd takes the initial cluster from the cluster it joins")
	}

	// Control: a member that starts a cluster takes no --join.
	plain, err := config.Parse([]byte(daemonsDoc(t)))
	require.NoError(t, err)
	for _, a := range service(t, plain, "mvm-orchd").Args {
		assert.NotContains(t, a, "--join")
	}

	_, err = config.Parse([]byte(joining(t, "    initialClusterState: existing\n")))
	require.NoError(t, err, "the state may be spelled out as existing")
}

func TestParse_OrchJoinIsRefusedBesideWhatItExcludesAndWhenItIsNotAnHTTPSURL(t *testing.T) {
	for name, tc := range map[string]struct{ doc, field string }{
		"restore":            {joining(t, "    restore: true\n"), "spec.orch.join"},
		"an initial cluster": {strings.Replace(joining(t, ""), "    join:", "    initialCluster:\n      host-1: https://192.168.0.40:2380\n    join:", 1), "spec.orch.initialCluster"},
		"the state new":      {joining(t, "    initialClusterState: new\n"), "spec.orch.initialClusterState"},
		"http":               {strings.Replace(joining(t, ""), "https://192.168.0.41:2379", "http://192.168.0.41:2379", 1), "spec.orch.join"},
		"no port":            {strings.Replace(joining(t, ""), "https://192.168.0.41:2379", "https://192.168.0.41", 1), "spec.orch.join"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := config.Parse([]byte(tc.doc))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.field)
		})
	}
}

func TestMachineAPIClashIsOnePortOnOneAddressWhileTheMachineAPIIsServed(t *testing.T) {
	for _, tc := range []struct {
		listen, zone, peer string
		clash              bool
	}{
		{"", "m.example.test", "192.168.0.10:7600", true},
		{"192.168.0.10:7600", "m.example.test", "0.0.0.0:7600", true},
		{"", "", "192.168.0.10:7600", false},
		{"", "m.example.test", "192.168.0.10:7601", false},
		{"192.168.0.10:7600", "m.example.test", "10.0.0.1:7600", false},
		{"", "m.example.test", "", false},
	} {
		assert.Equal(t, tc.clash, config.MachineAPIClash(tc.listen, tc.zone, tc.peer) != "", "%+v", tc)
	}
}
