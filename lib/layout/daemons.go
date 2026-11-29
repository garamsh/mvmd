package layout

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"

	"github.com/garamsh/naru/lib/identity"
	"github.com/garamsh/naru/lib/wire"
)

// spec.host.network, spec.signer, spec.orch, spec.proxy and spec.metrics, which make init run the
// virtual networks' part of naru-hostd, naru-signer, naru-orchd and naru-proxy
// (docs/architecture/adr/0050-the-image-carries-orch-and-the-signer-and-init-runs-them-as-separate-users-from-spec-orch-spec-signer-and-spec-metrics.md).
// naructl does not import init's config package, so these mirror its fields.
const (
	// OrchKeyFile is orch's private key, the one file of orch's directory that spec.files carries,
	// and OrchUID the user and group orch runs as and so owns it.
	OrchKeyFile        = "/run/naru-orchd/orch.key"
	OrchUID     uint32 = 6002
	// ProxyKeyFile is the zone certificate's private key, the one file of the proxy's directory
	// that spec.files carries, for the proxy's user alone.
	ProxyKeyFile = wire.ProxyRunDir + "/zone.key"
	// SignerNodeCertFile and SignerNodeKeyFile are the pair a signer issues its own Node, which
	// hostd and the AWS credential helper serve from on a Node whose spec.signer.nodeNames is set
	// (ADR 0125).
	SignerNodeCertFile = "/var/lib/naru/signer/node/tls.crt"
	SignerNodeKeyFile  = "/var/lib/naru/signer/node/tls.key"
)

// HostNetwork is spec.host.network: what naru-hostd's virtual networks are kept from.
type HostNetwork struct {
	ManagementPrefix netip.Prefix `yaml:"managementPrefix"`
	// EgressInterface is empty to give the networks no egress, and TunnelPort 0 for 51820.
	EgressInterface string `yaml:"egressInterface,omitempty"`
	TunnelPort      int    `yaml:"tunnelPort,omitempty"`
}

// HostOrch is spec.host.orch: what naru-hostd enrolls with orch from. EnrollKey is written to a
// file for hostd alone and never printed.
type HostOrch struct {
	URL, CASHA256, EnrollKey string
}

// Signer is spec.signer: the signer this Node runs. Its bootstrap, the recovery key's public half
// (a JSON document) and the PEM certificate request of the first root identity, is both or neither.
// A Replica signer is made a replica of another instead: it makes its join key at its first start,
// and Join, once root has authorised that key, says whom to join.
type Signer struct {
	PeerListen string
	PeerNames  []string
	// NodeNames are the addresses and DNS names the certificate the signer issues its own Node
	// names beside the host ID (spec.signer.nodeNames): each one the configuration already gives the
	// Node, as a peer name, an orch SAN or the host of an orch URL.
	NodeNames         []string
	RecoveryPublicKey string
	RootCSR           string
	Replica           bool
	Join              *SignerJoin
	// Restore fills the blank signer from a sealed bundle at its start (spec.signer.restore,
	// ADR 0127). It excludes the bootstrap and Replica.
	Restore *SignerRestore
}

// SignerRestore is spec.signer.restore: the sealed bundle, root's signed restore request for it
// and this Node, and the paths on the Node of the recovery key file and of its passphrase file.
type SignerRestore struct {
	Bundle                      []byte
	Authorisation               string
	RecoveryKey, PassphraseFile string
}

// SignerJoin is spec.signer.replica.join: the peer listener (host:port) of a signer that holds the
// authorities, the PEM of the orch authority its certificate chains to, and root's authorisation.
type SignerJoin struct {
	Peer, PeerCA, Authorisation string
}

// Orch is spec.orch: the orch member this Node runs, with its private key, which spec.files
// carries at OrchKeyFile for orch's user alone. The member's name is the Node's.
type Orch struct {
	PeerURL, ClientURL string
	// InitialCluster maps each member's name to its peer URL, this Node's among them.
	InitialCluster map[string]string
	// State is "new" or "existing"; empty is "new".
	State  string
	Listen string
	// MachineAPIListen is the Machine API's address, orch's default when empty, and MachineZone the
	// zone of Machines' stable names; without a zone orch serves no Machine API.
	MachineAPIListen, MachineZone string
	SANs                          []string
	// Certificate is orch's certificate then the authority's, CA the authority's and
	// RevocationPublicKey the PKIX PEM of the revocation key: all PEM.
	Certificate, CA, RevocationPublicKey string
	// HostCA is the PEM of the authority the hosts' API certificates chain to, which orch trusts
	// for them; orch presents its own certificate to the hosts. Empty leaves orch trusting CA.
	HostCA string
	// RecoveryPublicKey is the recovery key's public half, a JSON document; empty writes no snapshot.
	RecoveryPublicKey string
	// Key is the PEM of orch's private key. It is written to the file and never printed.
	Key string
	// Restore starts orchd waiting for root's snapshot (spec.orch.restore).
	Restore bool
	// Join is the client URL of a running member this one joins (spec.orch.join). The member then
	// has no initial cluster and its state is "existing"; it excludes Restore.
	Join string
}

// Proxy is spec.proxy: naru-proxy on this Node, terminating TLS with the zone's certificate (ADR
// 0112 item 4). Listen is init's ["0.0.0.0:443"] when empty and RouteMaxAge the proxy's 1h; Key is
// written to its file and never printed.
type Proxy struct {
	Listen           []string
	Certificate, Key string
	RouteMaxAge      string
}

// OrchExtension is the extension that carries naru-orchd and naru-signer.
const OrchExtension = "naru-orch"

// Extension is one entry of spec.extensions. An entry with no SHA256 is resolved by init to the one
// stored image of its name built for init's version (ADR 0084).
type Extension struct {
	Name   string `yaml:"name"`
	SHA256 string `yaml:"sha256,omitempty"`
}

type extensionSpec struct {
	Name   string `yaml:"name"`
	SHA256 string `yaml:"sha256,omitempty"`
}

var extensionDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

type hostOrchSpec struct {
	URL       string `yaml:"url"`
	CASHA256  string `yaml:"caSHA256"`
	EnrollKey string `yaml:"enrollKey"`
}

type hostNetworkSpec struct {
	ManagementPrefix string `yaml:"managementPrefix"`
	EgressInterface  string `yaml:"egressInterface,omitempty"`
	TunnelPort       int    `yaml:"tunnelPort,omitempty"`
}

type signerSpec struct {
	PeerListen string           `yaml:"peerListen,omitempty"`
	PeerNames  []string         `yaml:"peerNames,omitempty"`
	NodeNames  []string         `yaml:"nodeNames,omitempty"`
	Bootstrap  *signerBootstrap `yaml:"bootstrap,omitempty"`
	Replica    *signerReplica   `yaml:"replica,omitempty"`
	Restore    *signerRestore   `yaml:"restore,omitempty"`
}

type signerRestore struct {
	Bundle         string `yaml:"bundle"`
	Authorisation  string `yaml:"authorisation"`
	RecoveryKey    string `yaml:"recoveryKey"`
	PassphraseFile string `yaml:"passphraseFile"`
}

type signerReplica struct {
	Join *signerJoin `yaml:"join,omitempty"`
}

type signerJoin struct {
	Peer          string `yaml:"peer"`
	PeerCA        string `yaml:"peerCA"`
	Authorisation string `yaml:"authorisation"`
}

type signerBootstrap struct {
	RecoveryPublicKey string `yaml:"recoveryPublicKey"`
	RootCSR           string `yaml:"rootCSR"`
}

type orchSpec struct {
	PeerURL             string            `yaml:"peerURL"`
	ClientURL           string            `yaml:"clientURL"`
	InitialCluster      map[string]string `yaml:"initialCluster,omitempty"`
	InitialClusterState string            `yaml:"initialClusterState,omitempty"`
	Join                string            `yaml:"join,omitempty"`
	Listen              string            `yaml:"listen,omitempty"`
	MachineAPIListen    string            `yaml:"machineApiListen,omitempty"`
	MachineZone         string            `yaml:"machineZone,omitempty"`
	SANs                []string          `yaml:"sans,omitempty"`
	Certificate         string            `yaml:"certificate"`
	CA                  string            `yaml:"ca"`
	RevocationPublicKey string            `yaml:"revocationPublicKey"`
	HostCA              string            `yaml:"hostCA,omitempty"`
	RecoveryPublicKey   string            `yaml:"recoveryPublicKey,omitempty"`
	Restore             bool              `yaml:"restore,omitempty"`
}

type proxySpec struct {
	Listen      []string `yaml:"listen,omitempty"`
	Certificate string   `yaml:"certificate"`
	RouteMaxAge string   `yaml:"routeMaxAge,omitempty"`
}

type metricsSpec struct {
	Listen string `yaml:"listen"`
}

// fileOwner is a file's owner, numeric.
type fileOwner struct {
	UID uint32 `yaml:"uid"`
	GID uint32 `yaml:"gid"`
}

// checkDaemons reports the first thing init would refuse in the sections above, which would stop
// the Node booting or leave it without what orch needs.
func (n Node) checkDaemons() error {
	seen, digests, unpinned := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range n.Extensions {
		switch {
		case e.Name == "":
			return errors.New("an extension needs a name")
		case e.SHA256 == "" && unpinned[e.Name]:
			return fmt.Errorf("the extension %q is given twice with no SHA-256", e.Name)
		case e.SHA256 != "" && !extensionDigestRE.MatchString(e.SHA256):
			return fmt.Errorf("the extension %q needs the lowercase hex SHA-256 of its image, or none, not %q", e.Name, e.SHA256)
		case digests[e.SHA256]:
			return fmt.Errorf("the extension image %s is given twice", e.SHA256)
		}
		seen[e.Name] = true
		if e.SHA256 == "" {
			unpinned[e.Name] = true
		} else {
			digests[e.SHA256] = true
		}
	}
	if (n.Signer != nil || n.Orch != nil) && !seen[OrchExtension] {
		return fmt.Errorf("the signer and orch run from the %s extension: give --extension %s, or %s=<SHA-256 of its image> to pin it", OrchExtension, OrchExtension, OrchExtension)
	}
	if h := n.HostNetwork; h != nil {
		if n.Host == nil {
			return errors.New("the host network needs the host API: give the host authority and a region")
		}
		if !h.ManagementPrefix.IsValid() || h.ManagementPrefix != h.ManagementPrefix.Masked() {
			return fmt.Errorf("the management prefix %s is not a prefix with no host bits", h.ManagementPrefix)
		}
		if h.TunnelPort < 0 || h.TunnelPort > 65535 {
			return fmt.Errorf("the tunnel port %d is not a port", h.TunnelPort)
		}
	}
	if s := n.Signer; s != nil {
		if (s.RecoveryPublicKey == "") != (s.RootCSR == "") {
			return errors.New("the signer's bootstrap needs both the recovery public key and the root request, or neither")
		}
		if s.Replica && s.RootCSR != "" {
			return errors.New("a signer is initialised or made a replica, not both")
		}
		if s.Join != nil && !s.Replica {
			return errors.New("the signer joins as a replica: give --signer-replica")
		}
		if j := s.Join; j != nil && (j.Peer == "" || j.PeerCA == "" || j.Authorisation == "") {
			return errors.New("joining needs the peer, the PEM of the orch authority and root's authorisation")
		}
		if r := s.Restore; r != nil {
			if s.Replica || s.RootCSR != "" {
				return errors.New("a signer is initialised, made a replica or restored, one of them")
			}
			if len(r.Bundle) == 0 || r.Authorisation == "" || r.RecoveryKey == "" || r.PassphraseFile == "" {
				return errors.New("a restore needs the bundle, root's restore request, and the paths of the recovery key and its passphrase file on the Node")
			}
		}
		if (s.PeerListen == "") != (len(s.PeerNames) == 0) {
			return errors.New("the signer's peer listener needs both an address and the names of its certificate, or neither")
		}
		if err := n.checkNodeNames(); err != nil {
			return err
		}
	}
	if o := n.Orch; o != nil {
		if n.Signer == nil {
			return errors.New("orch asks the signer on this Node for every identity: run the signer here")
		}
		if o.PeerURL == "" || o.ClientURL == "" {
			return errors.New("orch needs its peer URL and its client URL")
		}
		if o.Join != "" {
			if len(o.InitialCluster) != 0 || o.Restore || (o.State != "" && o.State != "existing") {
				return errors.New("a member that joins a running one takes its initial cluster from it: it has no members, no restore and the state existing")
			}
		} else if len(o.InitialCluster) == 0 {
			return errors.New("orch needs the members of its cluster, or the running member it joins")
		} else if o.InitialCluster["naru-"+n.Name] != o.PeerURL {
			return fmt.Errorf("the initial cluster holds %q for this Node, not its peer URL %q", o.InitialCluster["naru-"+n.Name], o.PeerURL)
		}
		if o.Certificate == "" || o.CA == "" || o.RevocationPublicKey == "" || o.Key == "" {
			return errors.New("orch needs its certificate, the authority, the revocation public key and its key")
		}
		if o.HostCA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(o.HostCA)) {
			return errors.New("the host authority orch trusts is not a PEM certificate")
		}
		if s := o.State; s != "" && s != "new" && s != "existing" {
			return fmt.Errorf(`the initial cluster state is "new" or "existing", not %q`, s)
		}
	}
	if h := n.HostOrch; h != nil {
		if n.Host == nil {
			return errors.New("enrolling hostd with orch needs the host API: give the host authority and a region")
		}
		if h.URL == "" || h.CASHA256 == "" || h.EnrollKey == "" {
			return errors.New("hostd's enrollment needs orch's URL, the SHA-256 of its authority and the enrollment key")
		}
	}
	if p := n.Proxy; p != nil {
		if n.Host == nil {
			return errors.New("the proxy reads the routes naru-hostd writes: give the host authority and a region")
		}
		if p.Certificate == "" || p.Key == "" {
			return errors.New("the proxy needs the zone's certificate and its key")
		}
	}
	if n.MetricsListen != "" {
		if a, err := netip.ParseAddr(n.MetricsListen); err != nil || a.Zone() != "" {
			return fmt.Errorf("the metrics address %q is not an IP address", n.MetricsListen)
		}
	}
	return nil
}

// daemonSpecs sets the sections and the orch key into the configuration.
func (n Node) daemonSpecs(c *nodeConfig) {
	for _, e := range n.Extensions {
		c.Spec.Extensions = append(c.Spec.Extensions, extensionSpec{Name: e.Name, SHA256: e.SHA256})
	}
	if h := n.HostNetwork; h != nil && c.Spec.Host != nil {
		c.Spec.Host.Network = &hostNetworkSpec{ManagementPrefix: h.ManagementPrefix.String(), EgressInterface: h.EgressInterface, TunnelPort: h.TunnelPort}
	}
	if h := n.HostOrch; h != nil && c.Spec.Host != nil {
		c.Spec.Host.Orch = &hostOrchSpec{URL: h.URL, CASHA256: h.CASHA256, EnrollKey: h.EnrollKey}
	}
	if s := n.Signer; s != nil {
		c.Spec.Signer = &signerSpec{PeerListen: s.PeerListen, PeerNames: s.PeerNames, NodeNames: s.NodeNames}
		if s.Replica {
			c.Spec.Signer.Replica = &signerReplica{}
			if j := s.Join; j != nil {
				c.Spec.Signer.Replica.Join = &signerJoin{Peer: j.Peer, PeerCA: j.PeerCA, Authorisation: j.Authorisation}
			}
		}
		if s.RootCSR != "" {
			c.Spec.Signer.Bootstrap = &signerBootstrap{RecoveryPublicKey: s.RecoveryPublicKey, RootCSR: s.RootCSR}
		}
		if r := s.Restore; r != nil {
			c.Spec.Signer.Restore = &signerRestore{Bundle: base64.StdEncoding.EncodeToString(r.Bundle), Authorisation: r.Authorisation, RecoveryKey: r.RecoveryKey, PassphraseFile: r.PassphraseFile}
		}
	}
	if o := n.Orch; o != nil {
		c.Spec.Orch = &orchSpec{
			PeerURL: o.PeerURL, ClientURL: o.ClientURL, InitialCluster: o.InitialCluster, InitialClusterState: o.State,
			Listen: o.Listen, MachineAPIListen: o.MachineAPIListen, MachineZone: o.MachineZone, SANs: o.SANs, Certificate: o.Certificate, CA: o.CA,
			RevocationPublicKey: o.RevocationPublicKey, HostCA: o.HostCA, RecoveryPublicKey: o.RecoveryPublicKey, Restore: o.Restore, Join: o.Join,
		}
		c.Spec.Files = append(c.Spec.Files, file{Path: OrchKeyFile, Mode: "0600", Content: o.Key, Owner: &fileOwner{UID: OrchUID, GID: OrchUID}})
	}
	if p := n.Proxy; p != nil {
		c.Spec.Proxy = &proxySpec{Listen: p.Listen, Certificate: p.Certificate, RouteMaxAge: p.RouteMaxAge}
		c.Spec.Files = append(c.Spec.Files, file{Path: ProxyKeyFile, Mode: "0600", Content: p.Key, Owner: &fileOwner{UID: wire.ProxyUID, GID: wire.ProxyUID}})
	}
	if n.MetricsListen != "" {
		c.Spec.Metrics = &metricsSpec{Listen: n.MetricsListen}
	}
}

// signerPair reports whether the Node's signer issues the Node its own certificate, which hostd
// serves, and the Node API too when the Node has no API authority (ADR 0125).
func (n Node) signerPair() bool { return n.Signer != nil && len(n.Signer.NodeNames) > 0 }

// checkNodeNames refuses a name of the Node's own certificate that init refuses: one that is no
// address or DNS name, a wildcard, or none of the names the configuration gives the Node.
func (n Node) checkNodeNames() error {
	given := slices.Clone(n.Signer.PeerNames)
	if o := n.Orch; o != nil {
		given = append(given, o.SANs...)
		for _, raw := range []string{o.PeerURL, o.ClientURL} {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				given = append(given, u.Hostname())
			}
		}
	}
	for _, name := range n.Signer.NodeNames {
		switch {
		case !identity.IsNodeName(name):
			return fmt.Errorf("the Node's certificate cannot name %q: it is no IP address or DNS name, or is a wildcard", name)
		case !slices.Contains(given, name):
			return fmt.Errorf("the Node's certificate names %q, which init takes only as a name the configuration gives the Node: give it as --signer-peer-name or --orch-san", name)
		}
	}
	return nil
}
