package machineapifake

import (
	"net/http"
	"strings"

	"github.com/garamsh/mvmd/lib/machineapi"
)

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

// read returns the file at p as a guest's read does (docs/architecture/naru/machines.md §The API, the
// files row): it follows no link. A link at p or at a directory of p, a file at a directory of p,
// and a directory at p refuse it; a file that is not there is not found.
func (mc *machine) read(p string) (b []byte, found bool, err error) {
	for _, d := range directories(p) {
		if _, ok := mc.links[d]; ok {
			return nil, false, refuse(http.StatusUnprocessableEntity, machineapi.CodeInvalid, "%s is a link, which a read does not follow", d)
		}
		if _, ok := mc.files[d]; ok {
			return nil, false, refuse(http.StatusUnprocessableEntity, machineapi.CodeInvalid, "%s is not a directory", d)
		}
	}
	if _, ok := mc.links[p]; ok {
		return nil, false, refuse(http.StatusUnprocessableEntity, machineapi.CodeInvalid, "%s is a link, which a read does not follow", p)
	}
	if mc.directory(p) {
		return nil, false, refuse(http.StatusUnprocessableEntity, machineapi.CodeInvalid, "%s is not a regular file", p)
	}
	b, found = mc.files[p]
	return b, found, nil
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
