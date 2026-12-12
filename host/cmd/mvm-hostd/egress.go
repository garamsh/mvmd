package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"time"

	"github.com/garamsh/mvmd/host/internal/egress"
	"github.com/garamsh/mvmd/host/internal/mvmd"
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
// the workspaces in file, drops those whose microVM mvmd no longer holds, and checks the gateway's
// health until ctx ends, setting its table at the first check.
func startEgress(ctx context.Context, gw netip.Addr, forbidden []netip.Prefix, file string, rt mvmd.Runtime, log *slog.Logger) (*egress.Gateway, error) {
	g, err := egress.New(egress.Config{
		Control: egressapi.NewClient(wire.EgressControlSocket), Listen: gw, Forbidden: forbidden, File: file, Log: log,
	})
	if err != nil {
		return nil, fmt.Errorf("--egress-state: %w", err)
	}
	lctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	ms, err := rt.ListMachines(lctx)
	if err != nil {
		return nil, fmt.Errorf("cannot list mvmd's machines for the egress gateway: %w", err)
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
	if err := g.Keep(live); err != nil {
		return nil, fmt.Errorf("--egress-state: %w", err)
	}
	go g.Run(ctx, egressCheckInterval)
	return g, nil
}
