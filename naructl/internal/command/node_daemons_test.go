package command_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// orchExtension is the value of --extension for the image that carries orch and the signer.
var orchExtension = "naru-orch=" + d("e")

// daemonInputs are the files the flags of gen node name, made from throwaway keys.
type daemonInputs struct {
	dir                                                                  string
	cert, pub, csr, key, recovery, enroll, authorisation                 string
	certPEM, keyPEM, enrollKey, authorisationText, recoveryText, csrText string
}

func newDaemonInputs(t *testing.T) daemonInputs {
	t.Helper()
	dir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "orch"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	revPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(revPub)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "root"}}, priv)
	require.NoError(t, err)
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	in := daemonInputs{
		dir: dir, certPEM: enc("CERTIFICATE", certDER), keyPEM: enc("PRIVATE KEY", keyDER), enrollKey: "enrollment-key-value\n",
		authorisationText: `{"signed":"authorisation"}`, recoveryText: `{"x25519":"AA","ed25519":"AA"}`, csrText: enc("CERTIFICATE REQUEST", csrDER),
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
		return p
	}
	in.cert, in.pub, in.csr, in.key = write("orch.crt", in.certPEM), write("revocation.pub", enc("PUBLIC KEY", pubDER)), write("root.csr", in.csrText), write("orch.key", in.keyPEM)
	in.recovery, in.enroll, in.authorisation = write("recovery.json", in.recoveryText), write("enroll.key", in.enrollKey), write("authorisation", in.authorisationText)
	return in
}

// hostNode makes the host authority and returns the flags of a Node that serves the host API.
func (dep deployment) hostFlags(t *testing.T) []string {
	t.Helper()
	mustRun(t, "gen", "host-ca", "--ca-dir", dep.ca)
	return []string{"--host-region", "seoul"}
}

type daemonsData struct {
	Spec struct {
		Host struct {
			RevocationPublicKey string `yaml:"revocationPublicKey"`
			Network             *struct {
				ManagementPrefix string `yaml:"managementPrefix"`
				EgressInterface  string `yaml:"egressInterface"`
				TunnelPort       int    `yaml:"tunnelPort"`
			} `yaml:"network"`
			Orch *struct {
				URL       string `yaml:"url"`
				CASHA256  string `yaml:"caSHA256"`
				EnrollKey string `yaml:"enrollKey"`
			} `yaml:"orch"`
		} `yaml:"host"`
		Signer *struct {
			PeerListen string   `yaml:"peerListen"`
			PeerNames  []string `yaml:"peerNames"`
			NodeNames  []string `yaml:"nodeNames"`
			Bootstrap  *struct {
				RecoveryPublicKey string `yaml:"recoveryPublicKey"`
				RootCSR           string `yaml:"rootCSR"`
			} `yaml:"bootstrap"`
			Replica *struct {
				Join *struct {
					Peer          string `yaml:"peer"`
					PeerCA        string `yaml:"peerCA"`
					Authorisation string `yaml:"authorisation"`
				} `yaml:"join"`
			} `yaml:"replica"`
			Restore *struct {
				Bundle         string `yaml:"bundle"`
				Authorisation  string `yaml:"authorisation"`
				RecoveryKey    string `yaml:"recoveryKey"`
				PassphraseFile string `yaml:"passphraseFile"`
			} `yaml:"restore"`
		} `yaml:"signer"`
		Orch *struct {
			PeerURL             string            `yaml:"peerURL"`
			ClientURL           string            `yaml:"clientURL"`
			InitialCluster      map[string]string `yaml:"initialCluster"`
			InitialClusterState string            `yaml:"initialClusterState"`
			Listen              string            `yaml:"listen"`
			MachineAPIListen    string            `yaml:"machineApiListen"`
			MachineZone         string            `yaml:"machineZone"`
			SANs                []string          `yaml:"sans"`
			Certificate         string            `yaml:"certificate"`
			CA                  string            `yaml:"ca"`
			RevocationPublicKey string            `yaml:"revocationPublicKey"`
			HostCA              string            `yaml:"hostCA"`
			RecoveryPublicKey   string            `yaml:"recoveryPublicKey"`
			Restore             bool              `yaml:"restore"`
			Join                string            `yaml:"join"`
		} `yaml:"orch"`
		Metrics *struct {
			Listen string `yaml:"listen"`
		} `yaml:"metrics"`
		Extensions []struct {
			Name   string `yaml:"name"`
			SHA256 string `yaml:"sha256"`
		} `yaml:"extensions"`
		Files []struct {
			Path    string `yaml:"path"`
			Mode    string `yaml:"mode"`
			Content string `yaml:"content"`
			Owner   *struct {
				UID uint32 `yaml:"uid"`
				GID uint32 `yaml:"gid"`
			} `yaml:"owner"`
		} `yaml:"files"`
	} `yaml:"spec"`
}

func parseDaemons(t *testing.T, path string) daemonsData {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var d daemonsData
	require.NoError(t, yaml.Unmarshal(b, &d))
	return d
}

func TestGenNode_WritesTheDaemonSectionsAndInitAcceptsThem(t *testing.T) {
	dep := newDeployment(t)
	in := newDaemonInputs(t)
	hostFlags := dep.hostFlags(t)
	hostAuthorityFile := filepath.Join(dep.ca, "host", "ca.pem")
	hostAuthority, err := os.ReadFile(hostAuthorityFile)
	require.NoError(t, err)
	// A deployment that rotates through the signer trusts two host authorities (ADR 0077): the file
	// holds the offline one and a second certificate.
	bothAuthorities := filepath.Join(t.TempDir(), "host-cas.pem")
	require.NoError(t, os.WriteFile(bothAuthorities, []byte(strings.TrimSuffix(string(hostAuthority), "\n")+"\n"+in.certPEM), 0o600))
	flags := append(hostFlags,
		"--host-management-prefix", "192.168.0.0/24", "--host-egress-interface", "eth0", "--host-tunnel-port", "51821",
		"--host-orch-url", "https://192.168.0.10:7500", "--host-orch-ca-sha256", d("a"), "--host-orch-enroll-key", in.enroll,
		"--signer", "--extension", orchExtension, "--signer-peer-listen", "192.168.0.10:7601", "--signer-peer-name", "192.168.0.10",
		"--signer-recovery-public", in.recovery, "--signer-root-csr", in.csr,
		"--orch-peer-url", "https://192.168.0.10:2380", "--orch-client-url", "https://192.168.0.10:2379",
		"--orch-member", "naru-node-1=https://192.168.0.10:2380", "--orch-member", "node-2=https://192.168.0.20:2380",
		"--orch-san", "192.168.0.10", "--orch-san", "127.0.0.1", "--orch-state", "new", "--orch-listen", "0.0.0.0:7500",
		"--orch-machine-api-listen", "192.168.0.10:7600", "--orch-machine-zone", "m.example.test",
		"--orch-certificate", in.cert, "--orch-ca", in.cert, "--orch-revocation-public-key", in.pub, "--orch-recovery-public", in.recovery, "--orch-key", in.key, "--orch-restore",
		"--orch-host-ca", bothAuthorities,
		"--metrics-listen", "192.168.0.10",
	)

	path := dep.node(t, "node-1", flags...)

	validate(t, path)
	got := parseDaemons(t, path)
	require.Len(t, got.Spec.Extensions, 1)
	assert.Equal(t, "naru-orch", got.Spec.Extensions[0].Name)
	assert.Equal(t, d("e"), got.Spec.Extensions[0].SHA256)
	require.NotNil(t, got.Spec.Host.Network)
	assert.Equal(t, "192.168.0.0/24", got.Spec.Host.Network.ManagementPrefix)
	assert.Equal(t, "eth0", got.Spec.Host.Network.EgressInterface)
	assert.Equal(t, 51821, got.Spec.Host.Network.TunnelPort)
	require.NotNil(t, got.Spec.Host.Orch)
	assert.Equal(t, "https://192.168.0.10:7500", got.Spec.Host.Orch.URL)
	assert.Equal(t, d("a"), got.Spec.Host.Orch.CASHA256)
	assert.Equal(t, in.enrollKey, got.Spec.Host.Orch.EnrollKey)
	require.NotNil(t, got.Spec.Signer)
	assert.Equal(t, "192.168.0.10:7601", got.Spec.Signer.PeerListen)
	assert.Equal(t, []string{"192.168.0.10"}, got.Spec.Signer.PeerNames)
	assert.Equal(t, []string{"192.168.0.10"}, got.Spec.Signer.NodeNames, "the signer issues its own Node the certificate its APIs serve, for --address")
	require.NotNil(t, got.Spec.Signer.Bootstrap)
	assert.Equal(t, in.recoveryText, got.Spec.Signer.Bootstrap.RecoveryPublicKey)
	assert.Equal(t, in.csrText, got.Spec.Signer.Bootstrap.RootCSR)
	assert.Nil(t, got.Spec.Signer.Replica)
	require.NotNil(t, got.Spec.Orch)
	assert.Equal(t, map[string]string{"naru-node-1": "https://192.168.0.10:2380", "node-2": "https://192.168.0.20:2380"}, got.Spec.Orch.InitialCluster)
	assert.Equal(t, "https://192.168.0.10:2379", got.Spec.Orch.ClientURL)
	assert.Equal(t, []string{"192.168.0.10", "127.0.0.1"}, got.Spec.Orch.SANs)
	assert.Equal(t, "192.168.0.10:7600", got.Spec.Orch.MachineAPIListen)
	assert.Equal(t, "m.example.test", got.Spec.Orch.MachineZone)
	assert.Equal(t, in.certPEM, got.Spec.Orch.Certificate)
	assert.Equal(t, in.recoveryText, got.Spec.Orch.RecoveryPublicKey)
	assert.True(t, got.Spec.Orch.Restore)
	assert.Equal(t, strings.TrimSuffix(string(hostAuthority), "\n")+"\n"+in.certPEM, got.Spec.Orch.HostCA, "orch trusts every certificate of the file for the hosts' certificates, not the first alone")
	require.NotNil(t, got.Spec.Metrics)
	assert.Equal(t, "192.168.0.10", got.Spec.Metrics.Listen)

	for _, f := range got.Spec.Files {
		assert.NotContains(t, f.Path, "/run/naru-hostd/tls.", "hostd serves the signer's pair, which init names")
		assert.NotEqual(t, "/run/naru-hostd/client-ca.crt", f.Path, "and trusts the signer's pool")
	}
	_, err = run(t, append([]string{"gen", "node", "--ca-dir", dep.ca, "--name", "node-1", "--address", "192.168.0.10/24", "--machine-prefix", "10.200.1.0/24",
		"--firecracker-sha256", d("7"), "--out", filepath.Join(t.TempDir(), "x.yaml"), "--host-client-ca", in.cert}, flags...)...)
	assert.ErrorContains(t, err, "takes no client authority", "the signer's pool holds the orch authority")

	var found bool
	for _, f := range got.Spec.Files {
		if f.Path != "/run/naru-orchd/orch.key" {
			continue
		}
		found = true
		assert.Equal(t, in.keyPEM, f.Content)
		assert.Equal(t, "0600", f.Mode, "orch's private key is readable by its owner alone")
		require.NotNil(t, f.Owner)
		assert.Equal(t, uint32(6002), f.Owner.UID, "orch runs as 6002 and must read it")
		assert.Equal(t, uint32(6002), f.Owner.GID)
	}
	assert.True(t, found, "orch's key is a spec.files entry, which GET /v1/config redacts")
}

func TestGenNode_AHostTrustsTheHostAuthorityAndTheOneOrchsCertificateChainsTo(t *testing.T) {
	dep := newDeployment(t)
	in := newDaemonInputs(t)
	path := dep.node(t, "node-1", append(dep.hostFlags(t), "--host-client-ca", in.cert)...)
	validate(t, path)
	hostAuthority, err := os.ReadFile(filepath.Join(dep.ca, "host", "ca.pem"))
	require.NoError(t, err)
	var clientCA string
	for _, f := range parseDaemons(t, path).Spec.Files {
		if f.Path == "/run/naru-hostd/client-ca.crt" {
			clientCA = f.Content
		}
	}
	assert.Contains(t, clientCA, string(hostAuthority), "hostd trusts the host authority")
	assert.Contains(t, clientCA, in.certPEM, "and the authority orch's certificate chains to")
}

func TestGenNode_ASignersNodeNamesAreItsAddressAndServingAddressesEachOneTheConfigurationGives(t *testing.T) {
	dep := newDeployment(t)
	base := []string{"--signer", "--extension", orchExtension, "--signer-peer-listen", "192.168.0.10:7601", "--signer-peer-name", "192.168.0.10"}
	got := parseDaemons(t, dep.node(t, "node-1", append(base, "--serving-address", "10.0.0.5", "--signer-peer-name", "10.0.0.5")...))
	assert.Equal(t, []string{"192.168.0.10", "10.0.0.5"}, got.Spec.Signer.NodeNames)

	_, err := run(t, "gen", "node", "--ca-dir", dep.ca, "--name", "node-1", "--address", "192.168.0.10/24", "--machine-prefix", "10.200.1.0/24",
		"--firecracker-sha256", d("7"), "--out", filepath.Join(t.TempDir(), "x.yaml"), "--serving-address", "10.0.0.5", "--signer", "--extension", orchExtension,
		"--signer-peer-listen", "192.168.0.10:7601", "--signer-peer-name", "192.168.0.10")
	assert.ErrorContains(t, err, `"10.0.0.5"`, "a serving address the configuration does not give is refused at generation")
	assert.ErrorContains(t, err, "--signer-peer-name or --orch-san")
}

func TestGenNode_ASignerReplicaMakesItsJoinKeyFirstAndJoinsOnceAuthorised(t *testing.T) {
	dep := newDeployment(t)
	in := newDaemonInputs(t)

	first := parseDaemons(t, dep.node(t, "node-1", "--signer", "--extension", orchExtension, "--signer-replica", "--signer-peer-listen", "192.168.0.10:7601", "--signer-peer-name", "192.168.0.10"))
	require.NotNil(t, first.Spec.Signer)
	require.NotNil(t, first.Spec.Signer.Replica, "a replica: {} makes the join key at the first start")
	assert.Nil(t, first.Spec.Signer.Replica.Join)
	assert.Nil(t, first.Spec.Signer.Bootstrap)

	path := dep.node(t, "node-1", "--signer", "--extension", orchExtension, "--signer-replica", "--signer-peer-listen", "192.168.0.10:7601", "--signer-peer-name", "192.168.0.10",
		"--signer-join-peer", "192.168.0.20:7601", "--signer-join-peer-ca", in.cert, "--signer-join-authorisation", in.authorisation)
	validate(t, path)
	second := parseDaemons(t, path)
	require.NotNil(t, second.Spec.Signer.Replica)
	require.NotNil(t, second.Spec.Signer.Replica.Join)
	assert.Equal(t, "192.168.0.20:7601", second.Spec.Signer.Replica.Join.Peer)
	assert.Equal(t, in.certPEM, second.Spec.Signer.Replica.Join.PeerCA)
	assert.Equal(t, in.authorisationText, second.Spec.Signer.Replica.Join.Authorisation)
}

func TestGenNode_ASignerRestoreCarriesTheBundleRootsRequestAndThePathsOfTheRecoveryFiles(t *testing.T) {
	dep := newDeployment(t)
	in := newDaemonInputs(t)
	bundle := filepath.Join(in.dir, "signer.bundle")
	require.NoError(t, os.WriteFile(bundle, []byte{0, 1, 2, 0xff}, 0o600))

	path := dep.node(t, "node-1", "--signer", "--extension", orchExtension, "--signer-peer-listen", "192.168.0.10:7601", "--signer-peer-name", "192.168.0.10",
		"--signer-restore-bundle", bundle, "--signer-restore-authorisation", in.authorisation,
		"--signer-restore-recovery-key", "/run/keys/recovery.key", "--signer-restore-passphrase-file", "/run/keys/recovery.pass")
	validate(t, path)
	got := parseDaemons(t, path).Spec.Signer
	require.NotNil(t, got.Restore)
	assert.Nil(t, got.Bootstrap)
	assert.Nil(t, got.Replica)
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 0xff}), got.Restore.Bundle, "the bundle's bytes, as base64 text")
	assert.Equal(t, in.authorisationText, got.Restore.Authorisation)
	assert.Equal(t, "/run/keys/recovery.key", got.Restore.RecoveryKey)
	assert.Equal(t, "/run/keys/recovery.pass", got.Restore.PassphraseFile)
}

func TestGenNode_AnExtensionWithNoDigestIsWrittenWithoutAShaAndInitAcceptsIt(t *testing.T) {
	dep := newDeployment(t)

	path := dep.node(t, "node-1", "--signer", "--extension", "naru-orch", "--extension", "tools="+d("1"), "--signer-peer-listen", "192.168.0.10:7601", "--signer-peer-name", "192.168.0.10")

	validate(t, path)
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc struct {
		Spec struct {
			Extensions []map[string]string `yaml:"extensions"`
		} `yaml:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(b, &doc))
	assert.Equal(t, []map[string]string{{"name": "naru-orch"}, {"name": "tools", "sha256": d("1")}}, doc.Spec.Extensions, "the entry of naru-orch has no sha256 key, not an empty one")
}

func TestGenNode_HostRevocationPublicKeyIsWrittenToSpecHostAndRefusedWithoutTheHostAPI(t *testing.T) {
	dep := newDeployment(t)
	in := newDaemonInputs(t)
	pub, err := os.ReadFile(in.pub)
	require.NoError(t, err)
	host := append(dep.hostFlags(t), "--host-orch-url", "https://192.168.0.10:7500", "--host-orch-ca-sha256", d("a"), "--host-orch-enroll-key", in.enroll)

	with := dep.node(t, "node-1", append(append([]string{}, host...), "--host-revocation-public-key", in.pub)...)
	without := dep.node(t, "node-2", host...)

	validate(t, with)
	assert.Equal(t, string(pub), parseDaemons(t, with).Spec.Host.RevocationPublicKey, "naru-hostd gets the key that verifies the list")
	assert.Empty(t, parseDaemons(t, without).Spec.Host.RevocationPublicKey, "control: no flag, no key")
	out, err := run(t, "gen", "node", "--ca-dir", dep.ca, "--name", "node-3", "--address", "192.168.0.12/24",
		"--machine-prefix", "10.200.3.0/24", "--firecracker-sha256", d("7"), "--host-revocation-public-key", in.pub,
		"--out", filepath.Join(t.TempDir(), "x"))
	require.Error(t, err, out)
	assert.Contains(t, out, "--host-revocation-public-key has no effect without --host-region")
}

func TestGenNode_NoDaemonFlagsLeavesTheSectionsOut(t *testing.T) {
	dep := newDeployment(t)

	got := parseDaemons(t, dep.node(t, "node-1"))

	assert.Nil(t, got.Spec.Signer)
	assert.Nil(t, got.Spec.Orch)
	assert.Nil(t, got.Spec.Metrics)
	assert.Nil(t, got.Spec.Host.Network)
	assert.Nil(t, got.Spec.Host.Orch)
}

func TestGenNode_DaemonFlagsRefuseWhatInitWouldRefuseOrWhatDoesNothing(t *testing.T) {
	dep := newDeployment(t)
	in := newDaemonInputs(t)
	host := dep.hostFlags(t)
	base := []string{
		"gen", "node", "--ca-dir", dep.ca, "--name", "node-1", "--address", "192.168.0.10/24",
		"--machine-prefix", "10.200.1.0/24", "--firecracker-sha256", d("7"),
	}
	orch := []string{
		"--signer", "--extension", orchExtension, "--orch-peer-url", "https://192.168.0.10:2380", "--orch-client-url", "https://192.168.0.10:2379",
		"--orch-member", "naru-node-1=https://192.168.0.10:2380", "--orch-certificate", in.cert, "--orch-ca", in.cert,
		"--orch-revocation-public-key", in.pub, "--orch-key", in.key,
	}
	without := func(drop ...string) []string {
		var out []string
		for i := 0; i < len(orch); i++ {
			if orch[i] == drop[0] {
				if len(drop) > 1 && orch[i+1] == drop[1] {
					i++
				} else if drop[0] != "--signer" {
					i++
				}
				continue
			}
			out = append(out, orch[i])
		}
		return out
	}
	tests := []struct {
		name  string
		flags []string
		want  string
	}{
		{"host network without the host API", []string{"--host-management-prefix", "192.168.0.0/24"}, "needs the host API"},
		{"management prefix with host bits", append([]string{"--host-management-prefix", "192.168.0.1/24"}, host...), "no host bits"},
		{"egress without a management prefix", append([]string{"--host-egress-interface", "eth0"}, host...), "--host-egress-interface has no effect without --host-management-prefix"},
		{"host orch without the host API", []string{"--host-orch-url", "https://192.168.0.10:7500", "--host-orch-ca-sha256", d("a"), "--host-orch-enroll-key", in.enroll}, "needs the host API"},
		{"host orch without a key", append([]string{"--host-orch-url", "https://192.168.0.10:7500", "--host-orch-ca-sha256", d("a")}, host...), "--host-orch-enroll-key"},
		{"orch without the signer", without("--signer"), "run the signer here"},
		{"signer without the naru-orch extension", without("--extension", orchExtension), "run from the naru-orch extension"},
		{"extension with an empty digest", []string{"--extension", "naru-orch="}, "is not <name> or <name>=<SHA-256"},
		{"extension with no name", []string{"--extension", "=" + d("e")}, "is not <name> or <name>=<SHA-256"},
		{"an extension with no digest given twice", []string{"--extension", "tools", "--extension", "tools"}, "given twice with no SHA-256"},
		{"extension with a short digest", []string{"--extension", "naru-orch=abcd"}, "lowercase hex SHA-256"},
		{"an extension image given twice", []string{"--extension", "tools=" + d("1"), "--extension", "more=" + d("1")}, "given twice"},
		{"orch without its key", without("--orch-key"), "needs its certificate"},
		{"orch cluster without this member", append(without("--orch-member"), "--orch-member", "node-2=https://192.168.0.20:2380"), "initial cluster holds"},
		{"orch host authority not a certificate", append(append([]string{}, orch...), "--orch-host-ca", in.key), "not a PEM certificate"},
		{"orch host authority without --orch-peer-url", []string{"--orch-host-ca", in.cert}, "--orch-host-ca has no effect without --orch-peer-url"},
		{"host client authority not a certificate", append([]string{"--host-client-ca", in.key}, host...), "not a PEM certificate"},
		{"host client authority without the host API", []string{"--host-client-ca", in.cert}, "--host-client-ca has no effect without --host-region"},
		{"orch flag without --orch-peer-url", []string{"--orch-ca", in.cert}, "--orch-ca has no effect without --orch-peer-url"},
		{"bootstrap beside replica", []string{"--signer", "--extension", orchExtension, "--signer-replica", "--signer-recovery-public", in.recovery, "--signer-root-csr", in.csr}, "not both"},
		{"bootstrap with one half", []string{"--signer", "--extension", orchExtension, "--signer-root-csr", in.csr}, "both the recovery public key and the root request"},
		{"join without replica", []string{"--signer", "--extension", orchExtension, "--signer-join-peer", "192.168.0.20:7601"}, "--signer-join-peer has no effect without --signer-replica"},
		{"restore beside a bootstrap", []string{"--signer", "--extension", orchExtension, "--signer-recovery-public", in.recovery, "--signer-root-csr", in.csr,
			"--signer-restore-bundle", in.authorisation, "--signer-restore-authorisation", in.authorisation, "--signer-restore-recovery-key", "/k", "--signer-restore-passphrase-file", "/p"}, "one of them"},
		{"restore without its request", []string{"--signer", "--extension", orchExtension, "--signer-restore-bundle", in.authorisation, "--signer-restore-recovery-key", "/k", "--signer-restore-passphrase-file", "/p"}, "a restore needs"},
		{"restore flag without the bundle", []string{"--signer", "--extension", orchExtension, "--signer-restore-recovery-key", "/k"}, "--signer-restore-recovery-key has no effect without --signer-restore-bundle"},
		{"signer flag without --signer", []string{"--signer-peer-listen", "192.168.0.10:7601"}, "--signer-peer-listen has no effect without --signer"},
		{"metrics listen not an address", []string{"--metrics-listen", "example.com"}, "not an IP address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append(append([]string{}, base...), "--out", filepath.Join(t.TempDir(), "x"))
			out, err := run(t, append(args, tt.flags...)...)
			require.Error(t, err, out)
			assert.Contains(t, out, tt.want)
		})
	}
}

func TestGenNode_TheOrchKeyAndTheEnrollmentKeyAreNeverPrinted(t *testing.T) {
	dep := newDeployment(t)
	in := newDaemonInputs(t)
	out := filepath.Join(t.TempDir(), "x")
	args := []string{
		"gen", "node", "--ca-dir", dep.ca, "--name", "node-1", "--address", "192.168.0.10/24",
		"--machine-prefix", "10.200.1.0/24", "--firecracker-sha256", d("7"), "--out", out,
		"--signer", "--extension", orchExtension, "--orch-peer-url", "https://192.168.0.10:2380", "--orch-client-url", "https://192.168.0.10:2379",
		"--orch-member", "naru-node-1=https://192.168.0.10:2380", "--orch-certificate", in.cert, "--orch-ca", in.cert,
		"--orch-revocation-public-key", in.pub, "--orch-key", in.key,
	}

	printed, err := run(t, append(args, dep.hostFlags(t)...)...)

	require.NoError(t, err, printed)
	assert.NotContains(t, printed, "PRIVATE KEY")
	assert.NotContains(t, printed, in.keyPEM)
	info, err := os.Stat(out)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the user data carries keys")
}

func TestGenNode_OrchJoinWritesTheRunningMemberInsteadOfTheClusterAndInitAcceptsIt(t *testing.T) {
	dep := newDeployment(t)
	in := newDaemonInputs(t)
	orch := []string{
		"--signer", "--extension", orchExtension, "--orch-peer-url", "https://192.168.0.10:2380", "--orch-client-url", "https://192.168.0.10:2379",
		"--orch-certificate", in.cert, "--orch-ca", in.cert, "--orch-revocation-public-key", in.pub, "--orch-key", in.key,
	}

	path := dep.node(t, "node-1", append(orch, "--orch-join", "https://192.168.0.20:2379")...)

	validate(t, path)
	got := parseDaemons(t, path)
	require.NotNil(t, got.Spec.Orch)
	assert.Equal(t, "https://192.168.0.20:2379", got.Spec.Orch.Join)
	assert.Empty(t, got.Spec.Orch.InitialCluster, "the member takes the initial cluster from the one it joins")

	base := []string{
		"gen", "node", "--ca-dir", dep.ca, "--name", "node-1", "--address", "192.168.0.10/24",
		"--machine-prefix", "10.200.1.0/24", "--firecracker-sha256", d("7"),
	}
	for name, tc := range map[string]struct {
		extra    []string
		want     string
		bareJoin bool
	}{
		"no join and no members": {nil, "the members of its cluster", false},
		"join with a member":     {[]string{"--orch-join", "https://192.168.0.20:2379", "--orch-member", "naru-node-1=https://192.168.0.10:2380"}, "takes its initial cluster", false},
		"join with restore":      {[]string{"--orch-join", "https://192.168.0.20:2379", "--orch-restore"}, "takes its initial cluster", false},
		"join with state new":    {[]string{"--orch-join", "https://192.168.0.20:2379", "--orch-state", "new"}, "takes its initial cluster", false},
		"join without orch":      {[]string{"--orch-join", "https://192.168.0.20:2379"}, "--orch-join has no effect without --orch-peer-url", true},
	} {
		t.Run(name, func(t *testing.T) {
			args := append(append([]string{}, base...), "--out", filepath.Join(t.TempDir(), "x"))
			if !tc.bareJoin {
				args = append(args, orch...)
			}
			out, err := run(t, append(args, tc.extra...)...)
			require.Error(t, err, out)
			assert.Contains(t, out, tc.want)
		})
	}
}
