package command

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/pflag"

	"github.com/garamsh/mvmd/lib/atomicfile"
	"github.com/garamsh/mvmd/lib/init/config"
)

// genMvmdConfig renders mvmd's configuration on a packaged host (ADR 0080): the operator's template
// executed over the installed guest manifest, the same template language init renders a naru host's
// mvmd configuration in. guest.json is the one place the mvm-guest package names its kernel, initrds
// and their digests, so an upgrade that changes them changes the configuration at the next start of
// mvmd.service and the operator's template never carries a digest to drift.
func genMvmdConfig(fs *pflag.FlagSet) runner {
	var tmpl, guest, out string
	fs.StringVar(&tmpl, "template", "", "the operator's template of mvmd's configuration, a Go text/template whose json function writes a value as JSON")
	fs.StringVar(&guest, "guest", "", "the guest manifest the template is executed over (the mvm-guest package installs /usr/lib/mvmd/guest/guest.json)")
	fs.StringVar(&out, "out", "", "the configuration to write, 0600, replaced whole")
	return func(args []string, stdout, stderr io.Writer) error {
		if err := require(fs, "template", "guest", "out"); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("gen mvmd-config takes no argument")
		}
		content, err := os.ReadFile(tmpl)
		if err != nil {
			return err
		}
		f := config.File{Path: out, Content: string(content), Template: config.TemplateGuest}
		b, err := f.Render(func() ([]byte, error) { return os.ReadFile(guest) })
		if err != nil {
			return err
		}
		if !json.Valid(b) {
			return fmt.Errorf("%s rendered over %s is not JSON", tmpl, guest)
		}
		if err := atomicfile.Write(out, b, 0o600); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "wrote %s\n", out)
		return nil
	}
}
