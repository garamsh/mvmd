package node

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/garamsh/mvmd/tooling/qemu/internal/consolepem"
	"github.com/garamsh/mvmd/tooling/qemu/internal/fixture"
)

// SignerPeerPort is the port of the peer listener of node-1's signer, at the Node's address.
const SignerPeerPort = "7601"

// Root is root of a cluster whose node-1 runs the signer: its person file at node-1's Node API, the
// key and request the signer issued its first certificate for, what the signer logged on node-1's
// console, and the recovery key naructl orch init made for the signer's bootstrap.
type Root struct {
	Person
	Key, CSR string
	// Cert is root's first certificate, PEM, as the signer logged it, and CertFile holds it.
	Cert, CertFile string
	// RevocationKey is the PKIX PEM of the revocation key's public half the signer logged.
	RevocationKey string
	// HostAuthority is the PEM of the signer's host authority, which the certificate of the signer's
	// own Node and of every host that joined chain to; Person.HostCA is the file that holds it.
	HostAuthority string
	// RecoveryKey and RecoveryPublic are the files of the recovery key, encrypted under
	// Person.Passphrase, and of its public half.
	RecoveryKey, RecoveryPublic string
}

// signerFiles are what node-1's signer is bootstrapped from, made before the Nodes boot: root's key
// and request, the recovery key, and the passphrase every person file of the cluster is under.
type signerFiles struct {
	people
	key, csr, recKey, recPub string
}

func newSignerFiles(spec ClusterSpec) (*signerFiles, error) {
	dir := filepath.Join(spec.Dir, "people")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	pass := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(pass, []byte(hex.EncodeToString(secret)+"\n"), 0o600); err != nil {
		return nil, err
	}
	s := &signerFiles{people: people{tool: spec.Naructl, dir: dir, pass: pass}}
	var err error
	if s.key, s.csr, err = s.request("root"); err != nil {
		return nil, err
	}
	rec := filepath.Join(dir, "recovery")
	if err := s.run("orch init", "orch", "init", "--out-dir", rec, "--passphrase-file", pass); err != nil {
		return nil, err
	}
	s.recKey, s.recPub = filepath.Join(rec, "recovery.key"), filepath.Join(rec, "recovery.pub")
	return s, nil
}

// flags are gen node's flags for node-1's signer: it runs from the naru-orch extension the data disk
// stores (naru ADR 0055), bootstraps from root's request and the recovery key, and issues its own Node the
// certificate its Node API and host API serve, for the Node's address, which is its peer listener's
// name (naru ADR 0125, 0126).
func (s *signerFiles) flags(c Config, ext fixture.Extension) []string {
	return []string{
		"--extension", fixture.ExtensionName + "=" + ext.SHA256, "--signer",
		"--signer-peer-listen", c.IP() + ":" + SignerPeerPort, "--signer-peer-name", c.IP(),
		"--signer-recovery-public", s.recPub, "--signer-root-csr", s.csr,
	}
}

// Bootstrap waits for node-1's signer to log root's certificate, the revocation key and the host
// authority on the console, as an operator reads them there (docs/operations/naru/first-hosts.md), and makes
// the cluster's people: root's person file, a reader root adds through node-1's Node API, and a
// person of an authority no Node trusts. It fills Root, API and each signer host's HostAPI. A cluster
// without a Node API has no signer, and Bootstrap does nothing.
func (c *Cluster) Bootstrap(ctx context.Context, timeout time.Duration) error {
	s := c.signer
	if s == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	first := c.Nodes[0]
	var rootPEM, revPEM, hostPEM string
	for {
		console := first.Console()
		certs, keys := consolepem.Extract(console, "CERTIFICATE"), consolepem.Extract(console, "PUBLIC KEY")
		if _, after, ok := strings.Cut(console, "host authority:"); ok && len(certs) > 0 && len(keys) > 0 {
			if host := consolepem.Extract(after, "CERTIFICATE"); len(host) > 0 {
				rootPEM, revPEM, hostPEM = certs[0], keys[0], host[0]
				break
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("node-1's signer logged no root certificate, revocation key and host authority on its console")
		case <-first.Done():
			return errors.New("node-1 stopped before its signer logged root's certificate")
		case <-time.After(time.Second):
		}
	}
	certFile, hostCA := filepath.Join(s.dir, "root.pem"), filepath.Join(s.dir, "host-ca.pem")
	if err := os.WriteFile(certFile, []byte(rootPEM), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(hostCA, []byte(hostPEM), 0o644); err != nil {
		return err
	}
	file, err := s.person("root", s.key, certFile)
	if err != nil {
		return err
	}
	root := &Root{
		Person: Person{File: file, Passphrase: s.pass, HostCA: hostCA, Endpoint: c.API.Addr},
		Key:    s.key, CSR: s.csr, Cert: rootPEM, CertFile: certFile, RevocationKey: revPEM, HostAuthority: hostPEM,
		RecoveryKey: s.recKey, RecoveryPublic: s.recPub,
	}
	// The reader is added through the Node API, which answers once init has started it with the pair
	// the signer issued.
	var reader string
	for {
		if reader, err = s.add(root.Person, "reader", "reader"); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("root could not add a reader through node-1's Node API: %w", err)
		case <-time.After(2 * time.Second):
		}
	}
	foreign, err := s.foreign("foreign")
	if err != nil {
		return err
	}
	c.Root = root
	c.API.Admin = root.Person
	c.API.Reader = root.Person
	c.API.Reader.File = reader
	c.API.Foreign = root.Person
	c.API.Foreign.File = foreign
	for _, h := range c.Hosts {
		ca, name := c.HostCA, ""
		if h.Index == 1 {
			// node-1's hostd serves the certificate its signer issued.
			ca = hostCA
		}
		h.Provisioner = root.Person.At(h.Addr, ca, name)
		h.Reader = c.API.Reader.At(h.Addr, ca, name)
		h.Foreign = c.API.Foreign.At(h.Addr, ca, name)
	}
	return nil
}
