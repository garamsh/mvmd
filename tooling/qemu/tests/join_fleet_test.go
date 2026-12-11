//go:build qemu_real

package tests_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/mvmd/tooling/qemu/internal/dhcpserver"
	"github.com/garamsh/mvmd/tooling/qemu/internal/node"
)

// The scenario below follows docs/operations/naru/first-hosts.md: hosts that boot from one installation seed
// and have nothing of their own but a DHCP lease (naru ADR 0058, 0059). Node 1 is the control host; the
// hosts are started beside the cluster, from the seed, with a blank data disk and no network-config.

const (
	// joinRegistryPort is where node 1 serves the image the joined hosts pull: a host that joined has a
	// blank data disk, so it has no registry of its own with the test image.
	joinRegistryPort = "5001"
	// joinVMMiB and joinVMCPUs are the memory and CPUs a joined host has besides what it needs to boot.
	joinVMMiB  = 1024
	joinVMCPUs = 4
)

var (
	joinApplied     = "join configuration applied revision=1"
	harnessRegistry = "/run/harness/registry"
)

// pendingHost is an element of orch's GET /v1/pending.
type pendingHost struct {
	HostID   string `json:"hostId"`
	Code     string `json:"code"`
	Address  string `json:"address"`
	Hardware *struct {
		CPUs        int    `json:"cpus"`
		MemoryBytes uint64 `json:"memoryBytes"`
		Disks       []struct {
			Size       uint64 `json:"size"`
			Partitions int    `json:"partitions"`
		} `json:"disks"`
		Links []struct {
			MAC string `json:"mac"`
		} `json:"links"`
	} `json:"hardware"`
}

func (f *fleet) pending() []pendingHost {
	f.t.Helper()
	code, b := f.get(1, http.MethodGet, "/v1/pending")
	require.Equal(f.t, http.StatusOK, code, string(b))
	var ps []pendingHost
	require.NoError(f.t, json.Unmarshal(b, &ps))
	return ps
}

// pendingWith is the pending host whose NIC has the MAC, once orch lists it.
func (f *fleet) pendingWith(mac string) pendingHost {
	f.t.Helper()
	var found pendingHost
	eventually(f.t, "orch lists the host of "+mac+" as pending", func() bool {
		for _, p := range f.pending() {
			if p.Hardware == nil {
				continue
			}
			for _, l := range p.Hardware.Links {
				if l.MAC == mac {
					found = p
					return true
				}
			}
		}
		return false
	})
	return found
}

// serveDHCP runs the fleet's DHCP server for the test's length: it gives the hosts of the Node
// numbers their addresses, as an operator's reservations do on a real network.
func (f *fleet) serveDHCP(total int, indexes ...int) {
	f.t.Helper()
	router := netip.MustParseAddr(node.Gateway)
	var reservations []dhcpserver.Reservation
	for _, i := range indexes {
		mac, err := net.ParseMAC(node.QEMUNetwork(i, total).MAC)
		require.NoError(f.t, err)
		reservations = append(reservations, dhcpserver.Reservation{MAC: mac, Address: netip.MustParseAddr(nodeIP(i))})
	}
	srv, err := dhcpserver.New(dhcpserver.Config{
		Prefix: netip.MustParsePrefix(managementPrefix), Address: router, MAC: net.HardwareAddr{0x02, 0, 0, 0, 0xfe, 0xfe},
		Router: router, DNS: []netip.Addr{router}, NTP: []netip.Addr{router}, Lease: 24 * time.Hour, Reservations: reservations,
	})
	require.NoError(f.t, err)
	conn, err := dhcpserver.ListenMulticast(f.c.Mcast)
	require.NoError(f.t, err)
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, conn)
	}()
	f.t.Cleanup(func() {
		cancel()
		<-done
	})
}

// bootFromSeed starts the host of Node number index from the installation seed: a blank data disk and
// no network-config.
func (f *fleet) bootFromSeed(iso string, index, total int) *node.Node {
	f.t.Helper()
	// A fleet's own size of a host's microVMs replaces the join test's.
	vmMiB, cpus := joinVMMiB, joinVMCPUs
	if f.opts.vmMiB > 0 {
		vmMiB = f.opts.vmMiB
	}
	if f.opts.vmCPUs > 0 {
		cpus = f.opts.vmCPUs
	}
	// An upgradable fleet's host boots a copy of the boot disk of its own, which an upgrade stages into,
	// as the fleet's other Nodes do (fleetOpts.upgradable).
	disk := filepath.Join(os.Getenv("NARU_IMAGE_DIR"), "naru.img")
	if f.opts.upgradable {
		disk = copyBootDisk(f.t)
	}
	nd, err := node.Start(node.Spec{
		Config: node.Config{Name: fmt.Sprintf("joined-%d", index), Index: index, Total: total, MemoryMiB: defaultNodeMiB + vmMiB, CPUs: cpus},
		Disk:   disk, WritableDisk: f.opts.upgradable, Dir: f.t.TempDir(), Mcast: f.c.Mcast, Seed: iso, BlankData: true, Capture: f.opts.capture,
	})
	require.NoError(f.t, err)
	f.t.Cleanup(func() {
		nd.Stop()
		f.t.Logf("console of %s:\n%s", nd.Name, nd.Console())
	})
	return nd
}
