package distro

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
)

// stateBytes is the size of a host's state disk, sparse: room for the Machines' root disks and
// the images mvmd converts.
const stateBytes = 16 << 30

// overlayBytes is the size of a host's root disk, which cloud-init grows its file system to.
const overlayBytes = "16G"

// Overlay writes a qcow2 disk at path whose backing file is the pinned image, so each host writes
// its own disk and the image stays as fetched. It needs qemu-img.
func Overlay(image, path string) error {
	abs, err := filepath.Abs(image)
	if err != nil {
		return err
	}
	return run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", abs, path, overlayBytes)
}

// StateDisk writes a sparse ext4 disk at path, labelled for StateMount, with fs-verity turned on,
// which mvmd's state directory needs (naru ADR 0143 item 1). It needs mkfs.ext4.
func StateDisk(path string) error {
	if err := sparse(path, stateBytes); err != nil {
		return err
	}
	return run("mkfs.ext4", "-q", "-F", "-L", stateLabel, "-O", "verity", path)
}

// InputsDisk writes an ext4 disk at path, labelled for InputsMount, that holds the tree of dir:
// the packages and the test programs every host reads. It needs mkfs.ext4.
func InputsDisk(dir, path string) error {
	var size int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err == nil {
			size += info.Size()
		}
		return err
	})
	if err != nil {
		return err
	}
	// Room for the file system's own blocks and the files' last blocks.
	if err := sparse(path, size+size/4+64<<20); err != nil {
		return err
	}
	return run("mkfs.ext4", "-q", "-F", "-L", inputsLabel, "-d", dir, path)
}

func sparse(path string, size int64) error {
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		return err
	}
	return os.Truncate(path, size)
}

func run(name string, args ...string) error {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, out)
	}
	return nil
}
