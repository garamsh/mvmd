package api

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/garamsh/mvmd/host/internal/mvmd"
)

// seedGuest gives a created microVM's guest its files, and the files of each disk it makes from a
// disk snapshot at that disk's mount, as mvmd's guest would hold them.
func (f *fakeRuntime) seedGuest(c mvmd.Create) {
	files := map[string][]byte{}
	for _, d := range c.Disks {
		if from, ok := f.diskFrom[d.ID]; ok && d.MountPath != "" {
			for p, b := range f.snapshotFiles[from] {
				files[d.MountPath+p] = b
			}
		}
	}
	for _, file := range c.Files {
		files[file.Path] = file.Content
	}
	if len(files) > 0 {
		f.guest[c.ID] = files
	}
}

// filesOnDisk returns the guest files below the mount of disk, by their path below it.
func (f *fakeRuntime) filesOnDisk(disk string) map[string][]byte {
	out := map[string][]byte{}
	for id, c := range f.created {
		for _, d := range c.Disks {
			if d.ID != disk || d.MountPath == "" {
				continue
			}
			for p, b := range f.guest[id] {
				if rest, ok := strings.CutPrefix(p, d.MountPath+"/"); ok {
					out["/"+rest] = b
				}
			}
		}
	}
	return out
}

// symlink plants a symbolic link at p to target in the guest of microVM, replacing whatever p held,
// as code running there would.
func (f *fakeRuntime) symlink(microVM, p, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.guest[microVM], p)
	if f.links[microVM] == nil {
		f.links[microVM] = map[string]string{}
	}
	f.links[microVM][p] = target
}

// resolve follows the links of the guest along p, as a read does, at most 40 of them, the most
// Linux follows.
func (f *fakeRuntime) resolve(microVM, p string) string {
	for range 40 {
		followed := false
		for i := 1; i <= len(p); i++ {
			if i < len(p) && p[i] != '/' {
				continue
			}
			target, ok := f.links[microVM][p[:i]]
			if !ok {
				continue
			}
			if !path.IsAbs(target) {
				target = path.Join(path.Dir(p[:i]), target)
			}
			p, followed = path.Join(target, p[i:]), true
			break
		}
		if !followed {
			return p
		}
	}
	return p
}

// readable refuses a read at p as mvmd's guest does: a link at p or at a directory of p, a file at
// a directory of p, or a directory at p, is invalid. A directory is any path something is kept
// below.
func (f *fakeRuntime) readable(microVM, p string) error {
	for i := 1; i <= len(p); i++ {
		if i < len(p) && p[i] != '/' {
			continue
		}
		d := p[:i]
		if _, ok := f.links[microVM][d]; ok {
			return fmt.Errorf("%w: %s is a link, which a read does not follow", mvmd.ErrInvalid, d)
		}
		if _, ok := f.guest[microVM][d]; ok && i < len(p) {
			return fmt.Errorf("%w: %s is not a directory", mvmd.ErrInvalid, d)
		}
	}
	return f.notFile(microVM, p)
}

// writable refuses a write at p as mvmd's guest does: a link or a file at a directory of p, or a
// directory at p, is invalid. A directory is any path something is kept below.
func (f *fakeRuntime) writable(microVM, p string) error {
	for i := 1; i < len(p); i++ {
		if p[i] != '/' {
			continue
		}
		d := p[:i]
		if _, ok := f.links[microVM][d]; ok {
			return fmt.Errorf("%w: %s is a link, which a write does not follow", mvmd.ErrInvalid, d)
		}
		if _, ok := f.guest[microVM][d]; ok {
			return fmt.Errorf("%w: %s is not a directory", mvmd.ErrInvalid, d)
		}
	}
	return f.notFile(microVM, p)
}

// notFile refuses p when it is a directory: something is kept below it.
func (f *fakeRuntime) notFile(microVM, p string) error {
	for _, k := range append(slices.Collect(maps.Keys(f.guest[microVM])), slices.Collect(maps.Keys(f.links[microVM]))...) {
		if strings.HasPrefix(k, p+"/") {
			return fmt.Errorf("%w: %s is not a regular file", mvmd.ErrInvalid, p)
		}
	}
	return nil
}
