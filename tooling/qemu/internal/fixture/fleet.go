package fixture

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// StageFleet builds the test programs of the package-host fleet (tooling/qemu/fleet) and the
// registry into out, from the checkout at root:
//
//	bin/naru-registry                  the registry service the hosts run at RegistryAddr
//	bin/naru-netecho                   sends, receives and reports routes
//	bin/naru-nftprobe                  prints the host's nftables counters
//	bin/naru-lanclient                 connects to a leased LAN address and prints the answers
//	bin/naru-meshprobe                 connects between the hosts' mesh addresses
//	bin/naru-keyprobe                  scans for the private keys of given authorities
//	bin/naru-httpsecho                 the egress scenario's HTTPS destination
//	registry/                          see WriteFleetRegistry
//
// It returns the image the microVMs run, and the clients image: the same entry over the files the
// Debian packages clientDebs (paths of .deb files) install (DebLayer). Unlike Stage it reads
// nothing of the naru image: the hosts take the guest files from the mvm-guest package.
func StageFleet(root, out string, clientDebs []string) (entryImage, clientsImage Image, err error) {
	bin := filepath.Join(out, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		return Image{}, Image{}, err
	}
	entryDir, err := os.MkdirTemp("", "mvm-fleet-entry-")
	if err != nil {
		return Image{}, Image{}, err
	}
	defer func() { _ = os.RemoveAll(entryDir) }()
	module := filepath.Join(root, "tooling/qemu")
	for _, b := range []struct{ pkg, out string }{
		{"./cmd/naru-registry", filepath.Join(bin, "naru-registry")},
		{"./cmd/naru-netecho", filepath.Join(bin, "naru-netecho")},
		{"./cmd/naru-nftprobe", filepath.Join(bin, "naru-nftprobe")},
		{"./cmd/naru-lanclient", filepath.Join(bin, "naru-lanclient")},
		{"./cmd/naru-meshprobe", filepath.Join(bin, "naru-meshprobe")},
		{"./cmd/naru-keyprobe", filepath.Join(bin, "naru-keyprobe")},
		{"./cmd/naru-httpsecho", filepath.Join(bin, "naru-httpsecho")},
		{"./cmd/naru-entry", filepath.Join(entryDir, "entry")},
	} {
		if err := goBuild(module, b.pkg, b.out); err != nil {
			return Image{}, Image{}, err
		}
	}
	entry, err := os.ReadFile(filepath.Join(entryDir, "entry"))
	if err != nil {
		return Image{}, Image{}, err
	}
	clients, err := DebLayer(clientDebs)
	if err != nil {
		return Image{}, Image{}, fmt.Errorf("the clients layer: %w", err)
	}
	return WriteFleetRegistry(filepath.Join(out, "registry"), entry, clients, runtime.GOARCH)
}
