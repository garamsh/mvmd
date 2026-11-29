package node

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// testHostAuthority writes a TEST-ONLY host authority into caDir/host, as ca.pem and ca.key, which gen
// node signs the API pair of a host other than node-1 with, and its certificate to dir/host-ca.pem,
// whose path it returns. It is made only by the harness; gen node reads it from the directory gen
// host-ca writes, a naructl path removed in garamsh/naru#412 (f3) (ADR 0125 item 8). No product path
// uses it: a host of the product gets its pair from its signer or from its admission (ADR 0125). It exists only for the
// fleet tests whose hosts carry the harness's probes and forwards, which a host booted from the
// installation seed does not (docs/architecture/image.md, "A test-only host authority").
func testHostAuthority(caDir, dir string) (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "naru TEST-ONLY host authority"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	host := filepath.Join(caDir, "host")
	if err := os.MkdirAll(host, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(host, "ca.pem"), certPEM, 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(host, "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return "", err
	}
	out := filepath.Join(dir, "host-ca.pem")
	return out, os.WriteFile(out, certPEM, 0o644)
}
