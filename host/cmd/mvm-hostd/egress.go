package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/garamsh/mvmd/host/internal/egress"
	"github.com/garamsh/mvmd/host/internal/mvmd"
	"github.com/garamsh/mvmd/host/internal/network"
	"github.com/garamsh/mvmd/lib/egressapi"
	"github.com/garamsh/mvmd/lib/wire"
)

// egressCheckInterval is how often hostd checks the egress gateway's health, and sets its table
// again when it holds none, as after its restart.
const egressCheckInterval = 5 * time.Second

// hostRootFiles are where the distributions hostd runs on keep the bundle of trusted roots, the
// first that exists being the host's.
var hostRootFiles = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"}

// hostRoots returns the first of hostRootFiles that exists, or "" when none does.
func hostRoots() string {
	for _, f := range hostRootFiles {
		if _, err := os.Stat(f); err == nil {
			return f
		}
	}
	return ""
}

// startEgress makes hostd's side of the egress gateway that listens at gw (naru ADR 0081): it keeps
// the workspaces in file, drops those whose microVM mvmd no longer holds, at start and at each
// check, and checks the gateway's health until ctx ends, setting its table at the first check. The
// table forbids what gatewayForbidden answers.
func startEgress(ctx context.Context, gw netip.Addr, forbidden []netip.Prefix, management string, mesh func() []netip.Prefix, file string, rt mvmd.Runtime, log *slog.Logger) (*egress.Gateway, error) {
	lctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	info, err := rt.Info(lctx)
	if err != nil {
		return nil, fmt.Errorf("cannot read mvmd's Machine prefixes for the egress gateway: %w", err)
	}
	refused, err := gatewayForbidden(forbidden, management, info.MachinePrefixes, mesh)
	if err != nil {
		return nil, err
	}
	g, err := egress.New(egress.Config{
		Control: egressapi.NewClient(wire.EgressControlSocket), Listen: gw, Forbidden: refused, File: file,
		Live: func(ctx context.Context) (map[string]netip.Addr, error) { return liveMachines(ctx, rt) }, Log: log,
	})
	if err != nil {
		return nil, fmt.Errorf("--egress-state: %w", err)
	}
	live, err := liveMachines(lctx, rt)
	if err != nil {
		return nil, fmt.Errorf("cannot list mvmd's machines for the egress gateway: %w", err)
	}
	if err := g.Keep(live); err != nil {
		return nil, fmt.Errorf("--egress-state: %w", err)
	}
	go g.Run(ctx, egressCheckInterval)
	return g, nil
}

// gatewayForbidden answers the prefixes no destination of the egress gateway may resolve into
// (ADR 0081 item 3), each masked and listed once: forbidden (--forbidden-prefix), management
// (--management-prefix) when it is set, the prefixes mvmd gives this host's Machines' addresses
// from, read at hostd's start, and what mesh answers at each call, when it is not nil.
func gatewayForbidden(forbidden []netip.Prefix, management string, machinePrefixes []string, mesh func() []netip.Prefix) (func() []netip.Prefix, error) {
	fixed := slices.Clone(forbidden)
	if management != "" {
		p, err := netip.ParsePrefix(management)
		if err != nil {
			return nil, fmt.Errorf("--management-prefix: %w", err)
		}
		fixed = append(fixed, p.Masked())
	}
	for _, c := range machinePrefixes {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("mvmd's Machine prefix %q: %w", c, err)
		}
		fixed = append(fixed, p.Masked())
	}
	return func() []netip.Prefix {
		out := slices.Clone(fixed)
		if mesh != nil {
			for _, p := range mesh() {
				out = append(out, p.Masked())
			}
		}
		slices.SortFunc(out, netip.Prefix.Compare)
		return slices.Compact(out)
	}, nil
}

// meshForbidden answers, at each call, what of orch's mesh m holds: the mesh pool orch declared,
// and each peer's Machine prefixes and mesh address, which a pool need not hold.
func meshForbidden(m interface {
	MeshPool() netip.Prefix
	Peers() []network.Peer
}) func() []netip.Prefix {
	return func() []netip.Prefix {
		var out []netip.Prefix
		if p := m.MeshPool(); p.IsValid() {
			out = append(out, p)
		}
		for _, peer := range m.Peers() {
			out = append(out, peer.Prefixes...)
			if peer.Mesh.IsValid() {
				out = append(out, netip.PrefixFrom(peer.Mesh, peer.Mesh.BitLen()))
			}
		}
		return out
	}
}

// liveMachines answers the first IPv4 address of each Machine mvmd holds, by its name.
func liveMachines(ctx context.Context, rt mvmd.Runtime) (map[string]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ms, err := rt.ListMachines(ctx)
	if err != nil {
		return nil, err
	}
	live := map[string]netip.Addr{}
	for _, m := range ms {
		for _, a := range m.Addresses {
			if addr, err := netip.ParseAddr(a); err == nil && addr.Is4() {
				live[m.ID] = addr
				break
			}
		}
	}
	return live, nil
}
