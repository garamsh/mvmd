package machineapifake

import (
	"net/http"
	"path"
	"strings"

	"github.com/garamsh/naru/lib/machineapi"
)

// maxLinks is how many links a read follows before it gives up, as Linux's 40.
const maxLinks = 40

// write puts b at p as a guest's write does (docs/architecture/naru/machines.md §The API, the files row):
// it follows no link. A link or a file at a directory of p refuses it, as does a directory at p; a
// link at p is replaced. A directory is any path something is kept below, so the missing
// directories of p are made by keeping the file.
func (mc *machine) write(p string, b []byte) error {
	for _, d := range directories(p) {
		if _, ok := mc.links[d]; ok {
			return refuse(http.StatusUnprocessableEntity, machineapi.CodeInvalid, "%s is a link, which a write does not follow", d)
		}
		if _, ok := mc.files[d]; ok {
			return refuse(http.StatusUnprocessableEntity, machineapi.CodeInvalid, "%s is not a directory", d)
		}
	}
	if mc.directory(p) {
		return refuse(http.StatusUnprocessableEntity, machineapi.CodeInvalid, "%s is not a regular file", p)
	}
	delete(mc.links, p)
	mc.files[p] = b
	return nil
}

// read returns the file p names after following every link on the way, as a guest's read does.
func (mc *machine) read(p string) ([]byte, bool) {
	for range maxLinks + 1 {
		next, followed := mc.follow(p)
		if !followed {
			b, ok := mc.files[p]
			return b, ok
		}
		p = next
	}
	return nil, false
}

// follow replaces the first link on p with its target, and reports whether p held one.
func (mc *machine) follow(p string) (string, bool) {
	for _, d := range append(directories(p), p) {
		if target, ok := mc.links[d]; ok {
			if !path.IsAbs(target) {
				target = path.Join(path.Dir(d), target)
			}
			return path.Join(target, strings.TrimPrefix(p, d)), true
		}
	}
	return p, false
}

// directory reports whether something is kept below p.
func (mc *machine) directory(p string) bool {
	for k := range mc.files {
		if strings.HasPrefix(k, p+"/") {
			return true
		}
	}
	for k := range mc.links {
		if strings.HasPrefix(k, p+"/") {
			return true
		}
	}
	return false
}

// directories are the directories of the absolute, clean path p below the root, outermost first.
func directories(p string) []string {
	var out []string
	for i := 1; i < len(p); i++ {
		if p[i] == '/' {
			out = append(out, p[:i])
		}
	}
	return out
}
