// Package command is naructl's command line: the gen commands, and the clients of the Node API, the host API, the signer and orch.
package command

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/pflag"

	"github.com/garamsh/naru/lib/layout"
)

// list is a flag that may be given more than once.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func (l *list) Type() string { return "value" }

func require(fs *pflag.FlagSet, names ...string) error {
	set := setFlags(fs)
	for _, n := range names {
		if !set[n] {
			return fmt.Errorf("--%s is required", n)
		}
	}
	return nil
}

// needs refuses each of the flags given without the flag that makes it apply, which would otherwise
// be accepted and do nothing.
func needs(fs *pflag.FlagSet, with string, flags ...string) error {
	set := setFlags(fs)
	if set[with] {
		return nil
	}
	for _, f := range flags {
		if set[f] {
			return fmt.Errorf("--%s has no effect without --%s", f, with)
		}
	}
	return nil
}

// awsTogether refuses some of the four --aws flags without the others.
func awsTogether(fs *pflag.FlagSet) error {
	names := []string{"aws-region", "aws-trust-anchor", "aws-profile", "aws-role"}
	set := setFlags(fs)
	n := 0
	for _, f := range names {
		if set[f] {
			n++
		}
	}
	if n != 0 && n != len(names) {
		return fmt.Errorf("give all of --%s, or none", strings.Join(names, ", --"))
	}
	return nil
}

// parseRegistry reads one --registry value: host=<host> and the keys ca, username, password-file
// and helper, comma-separated. The CA and the password are read from their files here, so the
// user-data carries them and the Node reads no path of the operator's.
func parseRegistry(v string) (layout.Registry, error) {
	var r layout.Registry
	var caFile, passwordFile string
	for kv := range strings.SplitSeq(v, ",") {
		k, val, ok := strings.Cut(kv, "=")
		if !ok || val == "" {
			return r, fmt.Errorf("%q is not key=value", kv)
		}
		switch k {
		case "host":
			r.Host = val
		case "ca":
			caFile = val
		case "username":
			r.Username = val
		case "password-file":
			passwordFile = val
		case "helper":
			r.Helper = val
		default:
			return r, fmt.Errorf("the key %q is not one of host, ca, username, password-file, helper", k)
		}
	}
	if r.Host == "" {
		return r, errors.New("host=<host> is required")
	}
	if r.Helper != "" && (r.Username != "" || passwordFile != "") {
		return r, fmt.Errorf("%s gives both a helper and a username or password; give one", r.Host)
	}
	if (r.Username == "") != (passwordFile == "") {
		return r, fmt.Errorf("%s needs both username and password-file", r.Host)
	}
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			return r, err
		}
		r.CA = string(b)
	}
	if passwordFile != "" {
		b, err := os.ReadFile(passwordFile)
		if err != nil {
			return r, err
		}
		r.Password = strings.TrimRight(string(b), "\r\n")
	}
	return r, nil
}
