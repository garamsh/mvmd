package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/garamsh/mvmd/lib/atomicfile"
	"github.com/garamsh/mvmd/lib/egressapi"
)

// fileSuffix ends the name of a CA's file: the workspace's id, then fileSuffix.
const fileSuffix = ".json"

// Store keeps each workspace's CA in a file of its own, mode 0600, in a directory of mode 0700, so
// that only the gateway's user reads a key and a restart keeps the CA a guest trusts.
type Store struct {
	dir string
}

// file is what a CA's file holds: the destinations it was made for, its certificate and its key,
// each in PEM.
type file struct {
	Hosts       []string `json:"hosts"`
	Certificate string   `json:"certificate"`
	Key         string   `json:"key"`
}

// NewStore returns a Store in dir, which Save makes, mode 0700, when it does not exist.
func NewStore(dir string) *Store { return &Store{dir: dir} }

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+fileSuffix) }

// Save writes c as the CA of the workspace id, replacing whatever it held.
func (s *Store) Save(id string, c *CA) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		return err
	}
	f := file{
		Certificate: string(c.CertificatePEM()),
		Key:         string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	}
	for _, h := range c.hosts {
		f.Hosts = append(f.Hosts, h.String())
	}
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return atomicfile.Write(s.path(id), data, 0o600)
}

// LoadAll returns every CA the store holds, by its workspace's id. A file that does not read as a
// CA is an error that names it.
func (s *Store) LoadAll() (map[string]*CA, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]*CA{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make(map[string]*CA, len(entries))
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), fileSuffix)
		if !ok || !e.Type().IsRegular() || strings.HasPrefix(e.Name(), atomicfile.TempPrefix) {
			continue
		}
		c, err := s.load(id)
		if err != nil {
			return nil, fmt.Errorf("the CA in %s: %w", s.path(id), err)
		}
		out[id] = c
	}
	return out, nil
}

// load reads the CA of the workspace id and checks that its key is the certificate's.
func (s *Store) load(id string) (*CA, error) {
	data, err := os.ReadFile(s.path(id))
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair([]byte(f.Certificate), []byte(f.Key))
	if err != nil {
		return nil, err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("the key is not ECDSA P-256")
	}
	c := &CA{cert: pair.Leaf, key: key, leaves: map[string]*tls.Certificate{}}
	if !c.cert.IsCA || len(c.cert.PermittedDNSDomains) == 0 {
		return nil, errors.New("the certificate is not a name-constrained CA")
	}
	for _, h := range f.Hosts {
		d, err := egressapi.ParseDestination(h)
		if err != nil {
			return nil, err
		}
		c.hosts = append(c.hosts, d)
	}
	if len(c.hosts) == 0 {
		return nil, errors.New("the CA names no host")
	}
	return c, nil
}

// Remove deletes the CA of the workspace id; one the store does not hold is no error.
func (s *Store) Remove(id string) error {
	if err := os.Remove(s.path(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicfile.SyncDir(s.dir)
}
