package command

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/pflag"

	"github.com/garamsh/naru/lib/identity"
	"github.com/garamsh/naru/lib/orchapi"
)

// callerGrant replaces what orch grants a caller: the domains outside the zone it may publish
// aliases in (naru ADR 0112 item 3). An empty grant is asked for by name, so that a forgotten
// --alias-domain never withdraws one.
func callerGrant(fs *pflag.FlagSet) runner {
	o := newOrchFlags(fs)
	name := fs.String("name", "", "the caller, a lowercase DNS label")
	domains := fs.StringArray("alias-domain", nil, "a domain the caller may publish aliases in; repeat it for each; together they replace the grant")
	none := fs.Bool("no-alias-domains", false, "grant the caller no domain; published aliases stay")
	return func(args []string, stdout, _ io.Writer) error {
		if err := o.check(args, 0); err != nil {
			return err
		}
		if err := require(fs, "name"); err != nil {
			return err
		}
		if !identity.IsCallerName(*name) {
			return fmt.Errorf("--name %q is not a caller name: a lowercase DNS label", *name)
		}
		if *none == (len(*domains) > 0) {
			return errors.New("give --alias-domain, once for each domain, or --no-alias-domains")
		}
		_, cl, err := o.connect()
		if err != nil {
			return err
		}
		ctx, cancel := withTimeout()
		defer cancel()
		got, err := cl.ApplyCaller(ctx, *name, orchapi.CallerSpec{AliasDomains: append([]string{}, *domains...)})
		if err != nil {
			return err
		}
		granted := "no domain"
		if len(got.AliasDomains) > 0 {
			granted = strings.Join(got.AliasDomains, ", ")
		}
		_, _ = fmt.Fprintf(stdout, "naructl: the caller %s may publish aliases in %s\n", got.Name, granted)
		return nil
	}
}
