package command

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/pflag"

	"github.com/garamsh/mvmd/lib/atomicfile"
	"github.com/garamsh/mvmd/mvmctl/internal/cluster"
)

// genClusterHost renders one unit's flags on a member of a new cluster of package hosts from the
// cluster file every member is given alike (ADR 0091), so the flags are mvmd's, of the release
// installed, and the operator's input is the file alone.
func genClusterHost(fs *pflag.FlagSet) runner {
	var file, host, unit, outDir, pin string
	units := make([]string, len(cluster.Units))
	for i, u := range cluster.Units {
		units[i] = string(u)
	}
	fs.StringVar(&file, "cluster", cluster.EtcDir+"/cluster.json", "the cluster file (docs/operations/cluster-input.md)")
	fs.StringVar(&host, "host", "", "the member this host is, by its name in the cluster file (default: the hostname)")
	fs.StringVar(&unit, "unit", "", "the unit whose flags are written: "+strings.Join(units, ", "))
	fs.StringVar(&pin, "orch-ca-sha256", "", "with --unit hostd, the orch authority's key SHA-256, as mvmctl orch ca prints it")
	fs.StringVar(&outDir, "out-dir", cluster.EtcDir, "the directory the unit reads its flags from, where mvm-<unit>.env is written")
	return func(args []string, stdout, stderr io.Writer) error {
		if err := require(fs, "unit"); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("gen cluster-host takes no argument")
		}
		if pin != "" && cluster.Unit(unit) != cluster.Hostd {
			return errors.New("--orch-ca-sha256 is hostd's alone")
		}
		spec, err := cluster.ReadFile(file)
		if err != nil {
			return err
		}
		if host == "" {
			if host, err = os.Hostname(); err != nil {
				return fmt.Errorf("read the hostname; pass --host: %w", err)
			}
		}
		files, err := spec.Render(cluster.Unit(unit), host, pin)
		if err != nil {
			return err
		}
		for _, f := range files {
			p := filepath.Join(outDir, f.Path)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			if err := atomicfile.Write(p, []byte(f.Content), f.Mode); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(stdout, "wrote %s\n", p)
		}
		return nil
	}
}
