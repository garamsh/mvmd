package command

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/pflag"

	"github.com/garamsh/mvmd/mvmctl/internal/hostcheck"
	"github.com/garamsh/mvmd/mvmctl/internal/hostcheck/linux"
)

// hostCheck is host check: the conditions of naru ADR 0143 read from the host it runs on, one
// line each, and an error naming every unmet one.
func hostCheck(fs *pflag.FlagSet) runner {
	stateDir := fs.String("state-dir", "/var/lib/mvmd", "mvmd's state directory, the state_dir of its configuration; the check makes and removes a file in it, or in its nearest directory that exists")
	return func(args []string, stdout, _ io.Writer) error {
		if err := positional(args, 0); err != nil {
			return err
		}
		var missing []string
		for _, r := range hostcheck.Check(os.DirFS("/"), linux.Kernel{}, *stateDir) {
			if r.Met() {
				_, _ = fmt.Fprintf(stdout, "ok       %s\n", r.Condition)
				continue
			}
			_, _ = fmt.Fprintf(stdout, "missing  %s: %s\n", r.Condition, r.Missing)
			missing = append(missing, r.Condition)
		}
		if len(missing) > 0 {
			return fmt.Errorf("the host misses %d condition(s) naru runs under (naru ADR 0143): %s", len(missing), strings.Join(missing, "; "))
		}
		return nil
	}
}
