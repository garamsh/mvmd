package signer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/garamsh/naru/lib/identity"
)

// NodeOptions is the signer's own Node, which the signer issues a host certificate that the Node
// API and hostd serve (naru ADR 0125).
type NodeOptions struct {
	// ID is the Node's host ID, its metadata.name: the certificate's CN and first DNS name.
	ID string
	// Names are the DNS names and IP addresses the certificate names beside ID and 127.0.0.1.
	Names []string
	// Dir is where the certificate, its key and the pool of the APIs' clients are written.
	Dir string
}

// The files of NodeOptions.Dir, each mode 0600 and the signer's user's: init and hostd run as root.
const (
	nodeCertFile     = "tls.crt"
	nodeKeyFile      = "tls.key"
	nodeClientCAFile = "client-ca.crt"
)

// nodeRecordFile, in the signer's directory, is the signer's record of its own Node's certificate.
// It is this signer's alone: neither the bundle nor a replica carries it, and the blank directory
// of a new init or join starts without it.
const nodeRecordFile = "node.json"

// nodeRecord is the serial the Node's files are to hold, which is kept apart from hosts.json so
// that only the Node's own renewal replaces it. Once the list revokes it, the Node is ended: no
// list drops a serial, so the end holds across restarts and past the certificate's end.
type nodeRecord struct {
	Serial string `json:"serial,omitempty"`
}

// ErrNodeName refuses a name of the Node's certificate that another host's certificates are
// recorded under, which would let the Node pass for that host.
var ErrNodeName = errors.New("the Node's certificate would name another host")

func readNodeRecord(dir string) (nodeRecord, error) {
	var rec nodeRecord
	data, err := os.ReadFile(filepath.Join(dir, nodeRecordFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return rec, nil
	case err != nil:
		return rec, fmt.Errorf("read %s: %w", nodeRecordFile, err)
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return rec, fmt.Errorf("%w: %s: %w", errCorrupt, nodeRecordFile, err)
	}
	return rec, nil
}

func (r nodeRecord) marshal() []byte {
	b, _ := json.Marshal(r) // a plain field always marshals
	return b
}

// RenewNode issues the signer's Node a host certificate for a new key when the one in its
// directory is missing or not a pair with its key, is not under the host authority's key, names
// other names, or is in its last identity.HostRenewWindow. The new serial is recorded in
// node.json, and the old one revoked, in one commit before the files are written. A revocation of
// the Node's certificate is not renewed: it ends the Node (endRevokedNodeLocked). It writes the
// pool of the operator and orch authorities beside it whenever that has changed. It reports whether
// it issued a certificate; a signer with no Node or no authorities does nothing.
func (s *Signer) RenewNode() (bool, error) {
	n := s.node
	if n == nil {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.auth
	if cur == nil {
		return false, nil
	}
	if err := os.MkdirAll(n.Dir, 0o700); err != nil {
		return false, err
	}
	if err := os.Chmod(n.Dir, 0o700); err != nil {
		return false, err
	}
	pool := append(certPEM(cur.operator.cert), certPEM(cur.orch.cert)...)
	if err := writeChanged(filepath.Join(n.Dir, nodeClientCAFile), pool); err != nil {
		return false, err
	}
	if s.endRevokedNodeLocked() {
		return false, nil
	}
	for _, name := range n.Names {
		if name != n.ID && len(cur.hosts[name]) > 0 {
			return false, fmt.Errorf("%w: %s holds certificates of host %s", ErrNodeName, n.ID, name)
		}
	}
	now := s.now()
	held, due := nodeCertificate(cur, *n, now)
	if !due {
		return false, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, fmt.Errorf("generate the Node's key: %w", err)
	}
	issued, err := issueLeaf(cur.host, now, n.ID, identity.RoleHost, &key.PublicKey, serverAndClient, nodeNames(*n))
	if err != nil {
		return false, err
	}
	next := cur.withIssued(issued.Serial, identity.RoleHost)
	rec := nodeRecord{Serial: issued.Serial}
	files := []stagedFile{{issuedFile, next.marshalIssued()}, {nodeRecordFile, rec.marshal()}}
	// The serial the record names, and the one the files hold when a crash parted them or the
	// record was lost, are both the Node's earlier certificates.
	var revoke []string
	for _, old := range []string{s.nodeRec.Serial, held} {
		if old != "" && !cur.crl.Revokes(old) && !slices.Contains(revoke, old) {
			revoke = append(revoke, old)
		}
	}
	if len(revoke) > 0 {
		crl := next.successor(now)
		crl.Serials = slices.Sorted(slices.Values(slices.Concat(crl.Serials, revoke)))
		if err := next.signCRL(crl); err != nil {
			return false, err
		}
		files = append(files, stagedFile{crlFile, next.crlSigned})
	}
	if err := commitFiles(s.dir, files); err != nil {
		return false, err
	}
	s.auth, s.nodeRec = next, rec
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return false, fmt.Errorf("marshal the Node's key: %w", err)
	}
	if err := writeFile(filepath.Join(n.Dir, nodeKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return false, err
	}
	if err := writeFile(filepath.Join(n.Dir, nodeCertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.Certificate})); err != nil {
		return false, err
	}
	s.log.Info("issued the signer's own Node a host certificate", "host_id", n.ID, "serial", issued.Serial,
		"not_after", issued.NotAfter.UTC().Format(time.RFC3339), "revoked", revoke)
	return true, nil
}

// endRevokedNodeLocked ends the signer's own Node once the list revokes the serial its record
// names: it removes the pair, so that neither the Node API nor hostd serves it, and logs the end
// the first time it finds the pair. No later check issues the Node a certificate, since the
// record keeps the serial and no list drops one; only root's authorisation of the Node again, a
// new init or join into a blank directory, does. It reports whether the Node is ended. s.mu is
// held.
func (s *Signer) endRevokedNodeLocked() bool {
	if s.node == nil || s.auth == nil || s.nodeRec.Serial == "" || !s.auth.crl.Revokes(s.nodeRec.Serial) {
		return false
	}
	removed := false
	for _, name := range []string{nodeCertFile, nodeKeyFile} {
		err := os.Remove(filepath.Join(s.node.Dir, name))
		switch {
		case err == nil:
			removed = true
		case !errors.Is(err, os.ErrNotExist):
			s.log.Error("cannot remove the signer's own Node's revoked pair", "file", name, "err", err.Error())
		}
	}
	if removed {
		s.log.Error("a revocation ended the signer's own Node's certificate: its pair is removed, and none is issued until root authorises the Node again with a new init or join",
			"host_id", s.node.ID, "serial", s.nodeRec.Serial)
	}
	return true
}

// nodeCertificate reads the Node's certificate in n.Dir and reports its serial, when it is one the
// host authority signed, and whether a new one is due.
func nodeCertificate(a *authorities, n NodeOptions, now time.Time) (serial string, due bool) {
	certPath := filepath.Join(n.Dir, nodeCertFile)
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", true
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", true
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || c.CheckSignatureFrom(a.host.cert) != nil {
		return "", true
	}
	serial = identity.SerialOf(c)
	if _, err := tls.LoadX509KeyPair(certPath, filepath.Join(n.Dir, nodeKeyFile)); err != nil {
		return serial, true
	}
	want := nodeNames(n)
	return serial, !slices.Equal(sortedStrings(c.DNSNames), sortedStrings(want.DNSNames)) ||
		!slices.Equal(sortedIPs(c.IPAddresses), sortedIPs(want.IPAddresses)) ||
		!now.Before(c.NotAfter.Add(-identity.HostRenewWindow))
}

// nodeNames are the names of the Node's certificate: the host ID, n.Names, and 127.0.0.1.
func nodeNames(n NodeOptions) *x509.CertificateRequest {
	names := &x509.CertificateRequest{DNSNames: []string{n.ID}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	for _, name := range n.Names {
		if ip := net.ParseIP(name); ip != nil {
			names.IPAddresses = append(names.IPAddresses, ip)
		} else {
			names.DNSNames = append(names.DNSNames, name)
		}
	}
	return names
}

func sortedStrings(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}

func sortedIPs(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return sortedStrings(out)
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// writeChanged writes data to path unless the file holds it already, so a reader that watches the
// file sees a change only when there is one.
func writeChanged(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	return writeFile(path, data)
}
