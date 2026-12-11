package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/garamsh/naru/tooling/qemu/internal/naructl"
)

// refusingNaructl writes no key over one that is there, as naructl does, and refuses the first
// operator add, as node-1's Node API does before init has started it.
func refusingNaructl(t *testing.T) naructl.Tool {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
cmd=$2
while [ $# -gt 0 ]; do
  case "$1" in
    --key-out) [ -e "$2" ] && { echo "open $2: file exists" >&2; exit 1; }; : > "$2" ;;
    --csr-out|--out) : > "$2" ;;
  esac
  shift
done
if [ "$cmd" = add ] && [ ! -e ` + filepath.Join(dir, "refused") + ` ]; then
  : > ` + filepath.Join(dir, "refused") + `
  echo "connection refused" >&2
  exit 1
fi
`
	bin := filepath.Join(dir, "naructl")
	require.NoError(t, os.WriteFile(bin, []byte(script), 0o755))
	return naructl.Tool{Bin: bin}
}

func TestPeopleAdd_ARetryAfterARefusedAddSendsTheFirstRequestAgain(t *testing.T) {
	p := people{tool: refusingNaructl(t), dir: t.TempDir(), pass: "pass"}

	_, err := p.add(Person{}, "reader", "reader")
	require.ErrorContains(t, err, "connection refused", "the first add is refused")
	file, err := p.add(Person{}, "reader", "reader")

	require.NoError(t, err, "the retry")
	require.FileExists(t, file)
}
