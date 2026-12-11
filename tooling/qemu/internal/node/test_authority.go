package node

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/garamsh/naru/tooling/qemu/internal/fixture"
)

// TestAuthority is a TEST-ONLY authority the harness makes in Go. No product path makes one: naructl
// makes no authority, and a Node's pairs come from its signer or from its admission (naru ADR 0125 item 8).
// It signs what a Node that runs no signer serves in the tests that need one:
//   - the host API pair of a fleet host whose user-data the harness writes (ClusterSpec.Hosts other
//     than node-1; docs/architecture/naru/image.md, "A test-only authority");
//   - the Node API pair of the upgrade tests' Node and of the Node a microVM boots in the boot-set
//     test, whose data disk carries no naru-orch extension for a signer to run from, and the client
//     files the tests reach them with.
type TestAuthority struct {
	// CertPEM is the authority's certificate, which a client verifies the pairs it signs against.
	CertPEM []byte
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
}

// NewTestAuthority makes a TestAuthority named name, valid 30 days.
func NewTestAuthority(name string) (*TestAuthority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "naru TEST-ONLY " + name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &TestAuthority{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert: cert, key: key}, nil
}

// Serving signs a serving pair with CN cn, named cn as the signer names a Node's pair by its host ID,
// for the addresses ips, PEM. A host checks a peer's pair by that name when it fetches a volume from
// it over the mesh.
func (a *TestAuthority) Serving(cn string, ips ...net.IP) (certPEM, keyPEM []byte, err error) {
	return a.sign(&x509.Certificate{Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn}, IPAddresses: ips,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
}

// Client signs a client pair with CN cn and the Organization org, which an API takes the role from
// (naru:admin, naru:reader), PEM.
func (a *TestAuthority) Client(cn, org string) (certPEM, keyPEM []byte, err error) {
	return a.sign(&x509.Certificate{Subject: pkix.Name{CommonName: cn, Organization: []string{org}},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
}

func (a *TestAuthority) sign(tmpl *x509.Certificate) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl.SerialNumber = big.NewInt(now.UnixNano())
	tmpl.NotBefore, tmpl.NotAfter = now.Add(-time.Hour), a.cert.NotAfter
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

// The paths of naru-hostd's pair and of the authority it checks its clients against on a host whose
// pair the harness signs.
const (
	testHostCert     = "/run/naru-hostd/tls.crt"
	testHostKey      = "/run/naru-hostd/tls.key"
	testHostClientCA = "/run/naru-hostd/client-ca.crt"
)

// testHostFlags are the gen node flags a fleet host other than node-1 is written with, beside
// --host-region: naructl writes naru-hostd only for a Node whose signer issues its pair, so the host
// is written as one, whose signer placeTestHostPair then takes out (removed with garamsh/naru#468).
func testHostFlags(c Config, ext fixture.Extension) []string {
	return []string{"--signer", "--extension", fixture.ExtensionName + "=" + ext.SHA256,
		"--signer-peer-listen", c.net().IP + ":" + SignerPeerPort, "--signer-peer-name", c.net().IP}
}

// placeTestHostPair makes the user-data in file, which gen node wrote with testHostFlags, that of a
// host that runs no signer and serves a pair of a: it removes spec.signer, the naru-orch extension
// entry and spec.api, which serves the signer's pair, and gives naru-hostd the pair a signs for name
// and ips, and a as the authority of its clients, as files and flags. It copies the arguments
// lib/layout gave naru-hostd before naru ADR 0125 item 8, and is removed with garamsh/naru#468.
func placeTestHostPair(file string, a *TestAuthority, name string, ips []net.IP) error {
	certPEM, keyPEM, err := a.Serving(name, ips...)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	spec, ok := doc["spec"].(map[string]any)
	if !ok {
		return fmt.Errorf("%s has no spec", file)
	}
	if _, ok := spec["aws"]; ok {
		return fmt.Errorf("%s: spec.aws names the signer's pair, which a host whose pair the harness signs does not have", file)
	}
	delete(spec, "signer")
	delete(spec, "api")
	if exts, ok := spec["extensions"].([]any); ok {
		exts = slices.DeleteFunc(exts, func(e any) bool {
			m, ok := e.(map[string]any)
			return ok && m["name"] == fixture.ExtensionName
		})
		if len(exts) == 0 {
			delete(spec, "extensions")
		} else {
			spec["extensions"] = exts
		}
	}
	services, _ := spec["services"].([]any)
	var hostd map[string]any
	for _, s := range services {
		if m, ok := s.(map[string]any); ok && m["name"] == "naru-hostd" {
			hostd = m
		}
	}
	if hostd == nil {
		return fmt.Errorf("%s runs no naru-hostd", file)
	}
	args, _ := hostd["args"].([]any)
	hostd["args"] = append(args, "--cert", testHostCert, "--key", testHostKey, "--client-ca", testHostClientCA)
	files, _ := spec["files"].([]any)
	spec["files"] = append(files,
		map[string]any{"path": testHostCert, "mode": "0644", "content": string(certPEM)},
		map[string]any{"path": testHostKey, "mode": "0600", "content": string(keyPEM)},
		map[string]any{"path": testHostClientCA, "mode": "0644", "content": string(a.CertPEM)},
	)
	out, err := yaml.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(file, out, 0o600)
}
