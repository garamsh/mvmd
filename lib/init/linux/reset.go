package linux

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/garamsh/naru/lib/init/config"
	"github.com/garamsh/naru/lib/wire"
)

// ClearDataDisk removes everything on the mounted data disk except wire.DataResetKeeps, which is
// the reset of scope data (naru ADR 0082, naru ADR 0129): the stored configuration, the system extensions,
// what the file system itself keeps and the host's identity. It goes on past an entry it cannot
// remove and returns the first such error.
func (h *Host) ClearDataDisk() error {
	if h.dataMountPoint == "" {
		return errors.New("the data disk is not mounted")
	}
	keep, holds := map[string]bool{}, map[string]bool{}
	for _, p := range wire.DataResetKeeps {
		rel, err := filepath.Rel(wire.DataMount, p)
		if err != nil {
			return err
		}
		keep[rel] = true
		for d := filepath.Dir(rel); d != "."; d = filepath.Dir(d) {
			holds[d] = true
		}
	}
	return clearExcept(h.dataMountPoint, ".", keep, holds)
}

// HoldsSigner reports whether the mounted data disk holds config.SignerDir with any entry in it
// (naru ADR 0129). A directory that is not there holds nothing; one that cannot be read is an error.
func (h *Host) HoldsSigner() (bool, error) {
	if h.dataMountPoint == "" {
		return false, errors.New("the data disk is not mounted")
	}
	rel, err := filepath.Rel(wire.DataMount, config.SignerDir)
	if err != nil {
		return false, err
	}
	entries, err := os.ReadDir(filepath.Join(h.dataMountPoint, rel))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return len(entries) > 0, err
}

// clearExcept removes the entries of the directory rel under root that keep does not name, and
// clears in the same way each directory that holds names one. It goes on past an entry it cannot
// remove and returns the first such error.
func clearExcept(root, rel string, keep, holds map[string]bool) error {
	entries, err := os.ReadDir(filepath.Join(root, rel))
	if err != nil {
		return err
	}
	var first error
	for _, e := range entries {
		p := filepath.Join(rel, e.Name())
		var err error
		switch {
		case keep[p]:
		case holds[p] && e.IsDir():
			err = clearExcept(root, p, keep, holds)
		default:
			err = os.RemoveAll(filepath.Join(root, p))
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

// WipeDataDisk unmounts the data disk and blanks it: its first and its last blankProbe bytes become
// zeros, which is what leaves no file system signature and no partition table for the format of a
// blank disk to find (naru ADR 0070). It is the reset of scope all (naru ADR 0082).
func (h *Host) WipeDataDisk(d config.DataDisk) error {
	dev := d.Device
	if dev == "" {
		var err error
		if dev, err = h.scan(ext4Label, func(got string) bool { return got == d.Label }); err != nil {
			return fmt.Errorf("data disk %q: %w", d.Label, err)
		}
	}
	unmount := h.unmount
	if unmount == nil {
		unmount = func(dir string) error { return syscall.Unmount(dir, 0) }
	}
	if h.dataMountPoint != "" {
		if err := unmount(h.dataMountPoint); err != nil {
			return fmt.Errorf("unmount %s: %w", h.dataMountPoint, err)
		}
		h.dataMountPoint = ""
	}
	f, err := os.OpenFile(dev, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	size, err := f.Seek(0, 2)
	if err != nil {
		return err
	}
	zero := make([]byte, blankProbe)
	if _, err := f.WriteAt(zero[:min(size, blankProbe)], 0); err != nil {
		return fmt.Errorf("blank %s: %w", dev, err)
	}
	if size > blankProbe {
		if _, err := f.WriteAt(zero, size-blankProbe); err != nil {
			return fmt.Errorf("blank %s: %w", dev, err)
		}
	}
	return f.Sync()
}
