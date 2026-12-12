package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	hostegress "github.com/garamsh/mvmd/host/internal/egress"
	"github.com/garamsh/mvmd/host/internal/mvmd"
	"github.com/garamsh/mvmd/lib/egressapi"
	"github.com/garamsh/mvmd/lib/hostapi"
	"github.com/garamsh/mvmd/lib/wire"
)

// The guest paths of the gateway's CA (naru ADR 0081 item 13): the CA alone, and the bundle of the CA
// and the host's trusted roots. Both are under a directory no request's file may name.
const (
	caDir      = "/etc/mvm-egress"
	caPath     = caDir + "/ca.pem"
	bundlePath = caDir + "/ca-bundle.pem"
	caFileMode = 0o644
)

// proxyVars name the gateway as a Machine's HTTP proxy (naru ADR 0081 item 5); bundleVars point the
// common TLS clients at the bundle, and caVar Node.js at the CA alone, whose roots it adds to its
// own (item 13). hostd sets each one the request does not.
var (
	proxyVars  = []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"}
	bundleVars = []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"}
	caVar      = "NODE_EXTRA_CA_CERTS"
)

// addressTries bounds how many addresses a create with bindings asks mvmd for, each refused as
// another Machine's, before it fails.
const addressTries = 8

// errAddressIgnored is an mvmd that gave a Machine another address than the one it was asked for.
var errAddressIgnored = errors.New("the mvmd of this host does not take a requested address")

// errPrefixFull is a Machine prefix with no address left for a Machine with bindings.
var errPrefixFull = errors.New("the Machine prefix has no free address")

// gated reports whether the request's microVM leaves through the host's egress gateway: an
// image-form one on no network (naru ADR 0081 item 10). A network's member and an OS-form Node do
// not.
func gated(osForm bool, network string) bool { return !osForm && network == "" }

// checkGateway returns the fields of the request's gateway and files that the gateway or the guest
// would refuse: a gateway with a network or the OS form, which do not leave through it; one the
// gateway's own checks refuse; and a file under the directory the CA's files are written to.
func checkGateway(g *hostapi.Gateway, files []hostapi.File, osForm bool, network string) []string {
	var bad []string
	if g != nil && (!gated(osForm, network) || gatewayCheck(g) != nil) {
		bad = append(bad, "gateway")
	}
	if gated(osForm, network) {
		for i, f := range files {
			if f.Path == caDir || strings.HasPrefix(f.Path, caDir+"/") {
				bad = append(bad, fmt.Sprintf("files[%d]", i))
			}
		}
	}
	return bad
}

// gatewayCheck runs the gateway's checks of a table on one that holds the request's workspace
// alone, each secret it binds standing in with a host of its own, so that a malformed gateway is
// refused before anything is made.
func gatewayCheck(g *hostapi.Gateway) error {
	t := egressapi.Table{
		Listen:     netip.AddrFrom4([4]byte{192, 0, 2, 1}),
		Workspaces: []egressapi.Workspace{{ID: g.ID, Source: netip.AddrFrom4([4]byte{192, 0, 2, 2}), Hosts: g.Hosts, Bindings: bindings(g)}},
	}
	seen := map[egressapi.SecretRef]bool{}
	for _, b := range bindings(g) {
		if !seen[b.Secret] {
			seen[b.Secret] = true
			t.Secrets = append(t.Secrets, egressapi.Secret{SecretRef: b.Secret, Hosts: []string{"secret.invalid"}})
		}
	}
	_, err := t.Check()
	return err
}

// bindings are the gateway's bindings as the gateway's table holds them.
func bindings(g *hostapi.Gateway) []egressapi.Binding {
	var out []egressapi.Binding
	for _, b := range g.Bindings {
		out = append(out, egressapi.Binding{Placeholder: b.Placeholder, Secret: egressapi.SecretRef{Caller: b.Caller, Name: b.Secret}})
	}
	return out
}

// workspace is the request's gateway as hostd gives it to the gateway, from source.
func workspace(g *hostapi.Gateway, source netip.Addr) hostegress.Workspace {
	return hostegress.Workspace{ID: g.ID, Source: source, Hosts: g.Hosts, Bindings: bindings(g)}
}

// noEgress answers 501 to a request whose microVM would leave through a gateway the host has not.
func (s *Server) noEgress(w http.ResponseWriter) bool {
	if s.deps.Egress != nil {
		return false
	}
	writeJSON(w, http.StatusNotImplemented, hostapi.ErrorBody{Error: "this host was started with no --machine-gateway, so it has no egress gateway for a microVM on no network"})
	return true
}

// gatewayRule is the egress rule that admits a Machine to the gateway's port and no further port of
// the host (naru ADR 0081 item 1).
func (s *Server) gatewayRule() mvmd.Rule {
	port := uint32(gatewayPort())
	return mvmd.Rule{Prefix: netip.PrefixFrom(s.deps.Egress.Listen(), 32).String(), Protocol: "tcp", Ports: []hostapi.PortRange{{First: port, Last: port}}}
}

// withGatewayRule returns the policy with the gateway's rule added after the request's own, which
// stay direct exceptions (item 2).
func (s *Server) withGatewayRule(p mvmd.Policy) mvmd.Policy {
	p.Egress = append(slices.Clone(p.Egress), s.gatewayRule())
	return p
}

// gateThrough adds to the plan what routes its Machine through the gateway: the rule to its port
// and the proxy variables the request does not set.
func (s *Server) gateThrough(p *plan) {
	p.create.Policy = s.withGatewayRule(p.create.Policy)
	proxy := "http://" + netip.AddrPortFrom(s.deps.Egress.Listen(), gatewayPort()).String()
	p.create.Env = withDefaults(p.create.Env, proxyVars, proxy)
}

// gatewayPort is the port the gateway takes Machines' proxy connections on.
func gatewayPort() uint16 {
	port, _ := strconv.ParseUint(wire.EgressPort, 10, 16)
	return uint16(port)
}

// withDefaults returns env with each name of names that it does not set set to value.
func withDefaults(env map[string]string, names []string, value string) map[string]string {
	out := maps.Clone(env)
	if out == nil {
		out = map[string]string{}
	}
	for _, n := range names {
		if _, ok := out[n]; !ok {
			out[n] = value
		}
	}
	return out
}

// addAuthority adds to the plan the CA the gateway made for the workspace id, as files and the
// variables that point at them, when it made one. The files must leave the request's own within
// mvmd's bounds, or the request is invalid.
func (s *Server) addAuthority(ctx context.Context, p *plan, id string) error {
	ca, ok, err := s.deps.Egress.Authority(ctx, id)
	if err != nil || !ok {
		return err
	}
	bundle := ca
	if s.deps.HostRoots != "" {
		roots, err := os.ReadFile(s.deps.HostRoots)
		if err != nil {
			return fmt.Errorf("the host's trusted roots: %w", err)
		}
		bundle = ca + "\n" + string(roots)
	}
	files := append(slices.Clone(p.create.Files),
		hostapi.File{Path: caPath, Mode: caFileMode, Content: []byte(ca)},
		hostapi.File{Path: bundlePath, Mode: caFileMode, Content: []byte(bundle)})
	if len(checkFiles(files)) > 0 {
		return fmt.Errorf("%w: the files and the gateway's CA are more than %d files or %d bytes", mvmd.ErrInvalid, maxFiles, maxFilesContent)
	}
	p.create.Files = files
	p.create.Env = withDefaults(p.create.Env, bundleVars, bundlePath)
	p.create.Env = withDefaults(p.create.Env, []string{caVar}, caPath)
	return nil
}

// gatewayFail answers an error of the gateway: a secret the host was not given and a table the
// gateway refused are 409 gateway-refused, the rest 503, since the gateway does not answer.
func (s *Server) gatewayFail(w http.ResponseWriter, err error) {
	var e *egressapi.Error
	switch {
	case errors.Is(err, hostegress.ErrUnknownSecret), errors.As(err, &e) && e.Status == http.StatusBadRequest:
		writeJSON(w, http.StatusConflict, hostapi.ErrorBody{Error: err.Error(), Code: hostapi.CodeGatewayRefused})
	case errors.Is(err, mvmd.ErrInvalid):
		writeJSON(w, http.StatusUnprocessableEntity, hostapi.ErrorBody{Error: err.Error(), Fields: []string{"files"}})
	default:
		s.deps.Log.Error("the egress gateway failed a call", "err", err.Error())
		writeJSON(w, http.StatusServiceUnavailable, hostapi.ErrorBody{Error: "the host's egress gateway: " + err.Error()})
	}
}

// gatewayError marks an error of the gateway, so that createMicroVM answers it as one.
type gatewayError struct{ err error }

func (e gatewayError) Error() string { return e.err.Error() }
func (e gatewayError) Unwrap() error { return e.err }

// provisionBound makes a Machine whose gateway binds secrets at an address hostd chose, so that the
// gateway has made the workspace's CA, which the guest is given at its create, before the Machine
// boots (ADR 0098). The choice, the table and the create run alone among such creates; an address
// mvmd refuses as another Machine's is replaced by the next free one, addressTries times at most.
// A failure takes the workspace off the gateway again.
func (s *Server) provisionBound(ctx context.Context, p plan, g *hostapi.Gateway) (m mvmd.Machine, sizes map[string]uint64, err error) {
	eg := s.deps.Egress
	err = eg.Serialise(func() (err error) {
		defer func() {
			if err != nil {
				s.removeWorkspace(p.create.ID)
			}
		}()
		// The image is pulled before the choice, which other creates wait on.
		if p.repository != "" {
			if err := s.deps.Runtime.Pull(ctx, p.repository, p.create.ImageDigest); err != nil {
				return err
			}
			p.repository = ""
		}
		tried := map[netip.Addr]bool{}
		withCA := false
		for range addressTries {
			addr, err := s.freeAddress(ctx, tried)
			if err != nil {
				return err
			}
			tried[addr] = true
			if err := eg.Put(ctx, p.create.ID, workspace(g, addr)); err != nil {
				return gatewayError{err}
			}
			if !withCA {
				if err := s.addAuthority(ctx, &p, g.ID); err != nil {
					return gatewayError{err}
				}
				withCA = true
			}
			try := p
			try.create.RequestedIPv4 = addr.String()
			m, sizes, err = s.provision(ctx, try)
			if !errors.Is(err, mvmd.ErrConflict) || errors.Is(err, errAddressIgnored) {
				return err
			}
			// A Machine of the same name is a concurrent request's, which this one does not retry.
			if _, ierr := s.deps.Runtime.InspectMachine(ctx, p.create.ID); !errors.Is(ierr, mvmd.ErrNotFound) {
				return err
			}
		}
		return fmt.Errorf("%w: mvmd refused %d addresses as other Machines'", mvmd.ErrUnavailable, addressTries)
	})
	return m, sizes, err
}

// freeAddress returns the first IPv4 address of mvmd's Machine prefix that is no Machine's, no
// workspace's, not the gateway and not tried, the prefix's own and broadcast addresses aside.
func (s *Server) freeAddress(ctx context.Context, tried map[netip.Addr]bool) (netip.Addr, error) {
	info, err := s.deps.Runtime.Info(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	var prefix netip.Prefix
	for _, c := range info.MachinePrefixes {
		if pf, err := netip.ParsePrefix(c); err == nil && pf.Addr().Is4() {
			prefix = pf.Masked()
			break
		}
	}
	if !prefix.IsValid() {
		return netip.Addr{}, fmt.Errorf("%w: mvmd reports no IPv4 Machine prefix", mvmd.ErrUnavailable)
	}
	ms, err := s.deps.Runtime.ListMachines(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	taken := map[netip.Addr]bool{s.deps.Egress.Listen(): true}
	for _, a := range s.deps.Egress.Sources() {
		taken[a] = true
	}
	for _, m := range ms {
		for _, a := range m.Addresses {
			if addr, err := netip.ParseAddr(a); err == nil {
				taken[addr] = true
			}
		}
	}
	for a := prefix.Addr().Next(); prefix.Contains(a); a = a.Next() {
		if !prefix.Contains(a.Next()) {
			break // the broadcast address
		}
		if !taken[a] && !tried[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: %w %s", mvmd.ErrUnavailable, errPrefixFull, prefix)
}

// putWorkspace gives the gateway the workspace of a Machine mvmd chose the address of: one whose
// gateway binds no secret, or a resumed one.
func (s *Server) putWorkspace(ctx context.Context, name string, g *hostapi.Gateway, m mvmd.Machine) error {
	for _, a := range m.Addresses {
		if addr, err := netip.ParseAddr(a); err == nil && addr.Is4() {
			return s.deps.Egress.Put(ctx, name, workspace(g, addr))
		}
	}
	return errors.New("mvmd gave the Machine no IPv4 address")
}

// removeWorkspace takes the workspace of the microVM name off the gateway, in a context of its own,
// since the request's may be what ended. A failure is logged: hostd no longer holds the workspace,
// and its next health check of the gateway sets the table again.
func (s *Server) removeWorkspace(name string) {
	ctx, cancel := cleanupContext(context.Background())
	defer cancel()
	if err := s.deps.Egress.Remove(ctx, name); err != nil {
		s.deps.Log.Error("cannot take a workspace off the egress gateway", "machine", name, "err", err.Error())
	}
}

// dropWorkspace takes the workspace of the deleted microVM name off the gateway, and answers the
// gateway's failure, so that the caller retries the delete. A host with no gateway has none.
func (s *Server) dropWorkspace(ctx context.Context, w http.ResponseWriter, name string) bool {
	if s.deps.Egress == nil {
		return true
	}
	if err := s.deps.Egress.Remove(ctx, name); err != nil {
		s.gatewayFail(w, err)
		return false
	}
	return true
}
