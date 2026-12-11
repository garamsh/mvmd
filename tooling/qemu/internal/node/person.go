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
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/garamsh/naru/lib/identity"
	"github.com/garamsh/naru/tooling/qemu/internal/naructl"
)

// Person is who the test host reaches a Node's API or a host's API as (naru ADR 0125 item 7): the person
// file naructl operator person wrote and the file holding its passphrase, the authority the server's
// certificate chains to, the endpoint, and the name the server's certificate is checked against when
// it is not the endpoint's address (a joined host's h-<id>).
type Person struct {
	File, Passphrase, HostCA, Endpoint, ServerName string
}

// Args are the naructl flags that reach the server as the person.
func (p Person) Args() []string {
	args := []string{"--identity", p.File, "--passphrase-file", p.Passphrase, "--host-ca", p.HostCA, "--endpoint", p.Endpoint}
	if p.ServerName != "" {
		args = append(args, "--server-name", p.ServerName)
	}
	return args
}

// At is the person reaching another server: endpoint, the authority its certificate chains to, and
// the name it carries ("" for its address).
func (p Person) At(endpoint, hostCA, serverName string) Person {
	p.Endpoint, p.HostCA, p.ServerName = endpoint, hostCA, serverName
	return p
}

// Open reads the person file: its key and its certificate.
func (p Person) Open() (identity.Person, error) {
	pass, err := os.ReadFile(p.Passphrase)
	if err != nil {
		return identity.Person{}, err
	}
	data, err := os.ReadFile(p.File)
	if err != nil {
		return identity.Person{}, err
	}
	return identity.DecryptPerson(strings.TrimRight(string(pass), "\r\n"), data)
}

// people makes person files with naructl in dir, all under one passphrase file.
type people struct {
	tool naructl.Tool
	dir  string
	pass string
}

func (p people) run(what string, args ...string) error {
	if r := p.tool.Run(args...); r.Err != nil {
		return fmt.Errorf("%s: %w: %s", what, r.Err, strings.TrimSpace(r.Stderr+r.Stdout))
	}
	return nil
}

// request has naructl make the key and the certificate request of name, and returns their files.
func (p people) request(name string) (key, csr string, err error) {
	key, csr = filepath.Join(p.dir, name+".key"), filepath.Join(p.dir, name+".csr")
	return key, csr, p.run(name+"'s request", "operator", "request", "--name", name, "--key-out", key, "--csr-out", csr)
}

// person joins the certificate in certFile to key as name's encrypted person file.
func (p people) person(name, key, certFile string) (string, error) {
	out := filepath.Join(p.dir, name+".person")
	return out, p.run("the person file of "+name, "operator", "person", "--key", key, "--cert", certFile, "--passphrase-file", p.pass, "--out", out)
}

// add has root add name with the role through the signer that via reaches, and returns its person file.
// A retry after a refused add sends the request the first call made, since naructl writes no key
// over one that is there (#466).
func (p people) add(root Person, name, role string) (string, error) {
	key, csr := filepath.Join(p.dir, name+".key"), filepath.Join(p.dir, name+".csr")
	if _, err := os.Stat(key); err != nil {
		if key, csr, err = p.request(name); err != nil {
			return "", err
		}
	}
	crt := filepath.Join(p.dir, name+".crt")
	args := append([]string{"operator", "add", "--admin", root.File, "--passphrase-file", root.Passphrase, "--csr", csr, "--name", name, "--role", role,
		"--host-ca", root.HostCA, "--endpoint", root.Endpoint, "--out", crt}, serverName(root)...)
	if err := p.run("add "+name, args...); err != nil {
		return "", err
	}
	return p.person(name, key, crt)
}

func serverName(p Person) []string {
	if p.ServerName == "" {
		return nil
	}
	return []string{"--server-name", p.ServerName}
}

// foreign makes a person whose certificate an authority of its own signs, as root's would be, which
// no Node trusts: what a refusal of a client the handshake does not know is checked with.
func (p people) foreign(name string) (string, error) {
	key, csr, err := p.request(name)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(csr)
	if err != nil {
		return "", err
	}
	if block, _ := pem.Decode(b); block != nil {
		b = block.Bytes
	}
	req, err := x509.ParseCertificateRequest(b)
	if err != nil {
		return "", err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "naru test foreign operator authority"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return "", err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name, OrganizationalUnit: []string{string(identity.RoleRoot)}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, req.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	crt := filepath.Join(p.dir, name+".crt")
	if err := os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return "", err
	}
	return p.person(name, key, crt)
}
