package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/pflag"

	"github.com/garamsh/naru/lib/hostapi"
	"github.com/garamsh/naru/lib/identity"
	"github.com/garamsh/naru/lib/layout"
	"github.com/garamsh/naru/lib/layout/pki"
	"github.com/garamsh/naru/lib/wire"
	"github.com/garamsh/naru/naructl/internal/client"
)

// hostCallTimeout bounds a microVM create, which pulls an image and boots the Machine.
const hostCallTimeout = callTimeout * 10

func genHostClient(fs *pflag.FlagSet) runner {
	var endpoints list
	caDir := fs.String("ca-dir", "", "the cluster's directory that holds host/ca.pem and host/ca.key")
	role := fs.String("role", "", "provisioner (reads, creates and destroys microVMs) or reader (reads)")
	cn := fs.String("cn", "", "the certificate's CN, the caller's name in a host's request log (default naru-host-<role>)")
	out := fs.String("out", "", "the client file to write (0600: it carries a key; a file already there is replaced)")
	fs.Var(&endpoints, "endpoint", "a host's address, an IP address with or without a port (default "+wire.HostAPIPort+"), repeatable")
	return func(args []string, stdout, stderr io.Writer) error {
		if err := require(fs, "ca-dir", "role", "endpoint", "out"); err != nil {
			return err
		}
		if *cn == "" {
			*cn = "naru-host-" + *role
		}
		authority, err := pki.Load(filepath.Join(*caDir, pki.HostDir))
		if err != nil {
			return fmt.Errorf("the host authority (run gen host-ca first): %w", err)
		}
		f, err := client.IssueHost(authority, *role, *cn, endpoints)
		if err != nil {
			return err
		}
		if err := f.Write(*out); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "naructl: wrote %s for role %s\n", *out, *role)
		return nil
	}
}

// loadHost reads the host authority of caDir and returns the Host a Node serves with: the region,
// and the labels as key=value pairs.
func loadHost(caDir, region string, labels list) (*layout.Host, error) {
	ca, err := pki.Load(filepath.Join(caDir, pki.HostDir))
	if err != nil {
		return nil, fmt.Errorf("the host authority (run gen host-ca first): %w", err)
	}
	return hostOf(&layout.Host{CA: ca}, region, labels)
}

// hostOf is h with the region and the labels as key=value pairs.
func hostOf(h *layout.Host, region string, labels list) (*layout.Host, error) {
	h.Region, h.Labels = region, map[string]string{}
	for _, l := range labels {
		k, v, ok := strings.Cut(l, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("--host-label %q is not <key>=<value>", l)
		}
		h.Labels[k] = v
	}
	return h, nil
}

// caller is who a command acts as: a client file (--config) or a person the signer issued a
// certificate to (--identity), which a host that joined from the install seed accepts on its host API
// and on its Node API (ADR 0080, ADR 0100).
type caller struct {
	fs                                                     *pflag.FlagSet
	config, endpoint, serverName, identity, passfn, hostCA *string
}

func newCaller(fs *pflag.FlagSet, configUsage string) caller {
	return caller{
		fs:         fs,
		config:     fs.String("config", "", configUsage),
		endpoint:   fs.String("endpoint", "", "the address of the host or Node, an IP address with or without a port (default the client file's first endpoint)"),
		serverName: serverNameFlag(fs),
		identity:   fs.String("identity", "", "in place of --config, the person file naructl operator person wrote from a certificate the signer issued; needs --passphrase-file, --host-ca and --endpoint"),
		passfn:     fs.String("passphrase-file", "", "a file holding the passphrase of the person file"),
		hostCA:     fs.String("host-ca", "", "with --identity, the authority the host's certificate chains to, PEM: naructl signer ca --authority host"),
	}
}

// check refuses a command given a number of arguments other than positional, or none of --config and
// --identity, or both, or an --identity without what it dials with.
func (c caller) check(args []string, n int) error {
	if err := positional(args, n); err != nil {
		return err
	}
	set := setFlags(c.fs)
	switch {
	case set["config"] && set["identity"]:
		return errors.New("--config and --identity are two ways to name the caller: give one")
	case set["identity"]:
		if err := require(c.fs, "passphrase-file", "host-ca", "endpoint"); err != nil {
			return err
		}
	case set["config"]:
		if err := needs(c.fs, "identity", "passphrase-file", "host-ca"); err != nil {
			return err
		}
	default:
		return errors.New("--config or --identity is required")
	}
	return nil
}

// file returns the client file the caller dials with.
func (c caller) file() (client.File, error) {
	if *c.identity == "" {
		return client.LoadFile(*c.config)
	}
	return personClientFile(*c.identity, *c.passfn, *c.hostCA, *c.endpoint)
}

// personClientFile is the client file of the person file at personPath, opened with the passphrase
// in passPath, that dials endpoint and trusts the host authority in hostCAPath.
func personClientFile(personPath, passPath, hostCAPath, endpoint string) (client.File, error) {
	pass, err := passphrase(passPath)
	if err != nil {
		return client.File{}, err
	}
	data, err := os.ReadFile(personPath)
	if err != nil {
		return client.File{}, fmt.Errorf("read the person file: %w", err)
	}
	p, err := identity.DecryptPerson(pass, data)
	if err != nil {
		return client.File{}, err
	}
	warnRenewal(personNotice, personPath, p.Cert, time.Now())
	ca, err := os.ReadFile(hostCAPath)
	if err != nil {
		return client.File{}, fmt.Errorf("read the host authority: %w", err)
	}
	return client.PersonFile(p, string(ca), []string{endpoint})
}

// hostCall is a host API command: the flags every one takes, then dial and run.
type hostCall struct{ caller }

func newHostCall(fs *pflag.FlagSet) hostCall {
	return hostCall{newCaller(fs, "the client file written by gen host-client")}
}

func (c hostCall) dial() (*hostapi.Client, error) {
	f, err := c.file()
	if err != nil {
		return nil, err
	}
	return client.DialHost(f, *c.endpoint, *c.serverName)
}

// hostInfo is host: the host API's answer about the host itself.
func hostInfo(fs *pflag.FlagSet) runner {
	c := newHostCall(fs)
	return func(args []string, stdout, stderr io.Writer) error {
		if err := c.check(args, 0); err != nil {
			return err
		}
		cl, err := c.dial()
		if err != nil {
			return err
		}
		ctx, cancel := withTimeout()
		defer cancel()
		h, err := cl.Host(ctx)
		if err != nil {
			return err
		}
		return printJSON(stdout, h)
	}
}

func printJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

func microvmCreate(fs *pflag.FlagSet) runner {
	c := newHostCall(fs)
	var disks list
	var (
		file    = c.fs.StringP("file", "f", "", "the whole request as a JSON file; with it no other field is given")
		name    = c.fs.String("name", "", "the microVM's name, a DNS label")
		image   = c.fs.String("image", "", "repository@sha256:<digest>")
		cpu     = c.fs.Uint("cpu", 1, "virtual CPUs")
		memory  = c.fs.Uint64("memory", 256<<20, "memory in bytes")
		root    = c.fs.Uint64("root-disk", 1<<30, "root disk in bytes")
		network = c.fs.String("network", "", "the declared network the microVM is created on")
		fenced  = c.fs.Bool("fenced", false, "give the microVM a fence of its own: it is created and not started, and microvm fence renew arms it")

		bootSet  = c.fs.String("boot-set", "", "the OS form: the boot set the Node offers, in place of --image")
		cmdline  = c.fs.String("cmdline", "", "the OS form: kernel command line added to the boot set's")
		seed     = c.fs.String("seed", "", "the OS form: a file of the NoCloud user-data")
		dataDisk = c.fs.Uint64("data-disk", 0, "the OS form: the data disk in bytes")
	)
	c.fs.Var(&disks, "disk", "<name>=<bytes>, with ,ro for a read-only disk, repeatable")
	return func(args []string, stdout, stderr io.Writer) error {
		if err := c.check(args, 0); err != nil {
			return err
		}
		var spec hostapi.CreateRequest
		if *file != "" {
			set := map[string]bool{}
			c.fs.Visit(func(f *pflag.Flag) { set[f.Name] = true })
			for _, f := range []string{"name", "image", "cpu", "memory", "root-disk", "disk", "boot-set", "cmdline", "seed", "data-disk", "network", "fenced"} {
				if set[f] {
					return fmt.Errorf("-f carries the whole request, so --%s has no effect with it", f)
				}
			}
			b, err := os.ReadFile(*file)
			if err != nil {
				return err
			}
			dec := json.NewDecoder(strings.NewReader(string(b)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&spec); err != nil {
				return errors.New(*file + " is not a microVM request: " + err.Error())
			}
		} else if osForm := *bootSet != "" || *cmdline != "" || *seed != "" || *dataDisk != 0; osForm {
			set := map[string]bool{}
			c.fs.Visit(func(f *pflag.Flag) { set[f.Name] = true })
			for _, f := range []string{"image", "root-disk", "disk"} {
				if set[f] {
					return fmt.Errorf("--%s is the image form's: a microVM has an image or a boot set, not both", f)
				}
			}
			if err := require(c.fs, "name", "boot-set", "seed", "data-disk"); err != nil {
				return err
			}
			userData, err := os.ReadFile(*seed)
			if err != nil {
				return err
			}
			spec = hostapi.CreateRequest{
				Name: *name, CPU: uint32(*cpu), Memory: *memory, BootSet: *bootSet, Cmdline: *cmdline,
				Seed: userData, DataDisk: *dataDisk,
			}
		} else {
			if err := require(c.fs, "name", "image"); err != nil {
				return err
			}
			spec = hostapi.CreateRequest{Name: *name, Image: *image, CPU: uint32(*cpu), Memory: *memory, RootDiskBytes: *root}
			for _, d := range disks {
				disk, err := parseDisk(d)
				if err != nil {
					return fmt.Errorf("--disk: %w", err)
				}
				spec.Disks = append(spec.Disks, disk)
			}
		}
		if *file == "" {
			spec.Network, spec.Fenced = *network, *fenced
		}
		cl, err := c.dial()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), hostCallTimeout)
		defer cancel()
		m, created, err := cl.CreateMicroVMReport(ctx, spec)
		if err != nil {
			return err
		}
		if created {
			_, _ = fmt.Fprintf(stdout, "created %s\n", m.Name)
		} else {
			_, _ = fmt.Fprintf(stdout, "%s exists with this request\n", m.Name)
		}
		return printJSON(stdout, m)
	}
}

func parseDisk(s string) (hostapi.DiskSpec, error) {
	s, ro := strings.CutSuffix(s, ",ro")
	name, size, ok := strings.Cut(s, "=")
	n, err := strconv.ParseUint(size, 10, 64)
	if !ok || err != nil || name == "" {
		return hostapi.DiskSpec{}, fmt.Errorf("%q is not <name>=<bytes>[,ro]", s)
	}
	return hostapi.DiskSpec{Name: name, SizeBytes: n, ReadOnly: ro}, nil
}

func microvmGet(fs *pflag.FlagSet) runner {
	c := newHostCall(fs)
	return func(args []string, stdout, stderr io.Writer) error {
		if err := c.check(args, 1); err != nil {
			return err
		}
		cl, err := c.dial()
		if err != nil {
			return err
		}
		ctx, cancel := withTimeout()
		defer cancel()
		m, err := cl.MicroVM(ctx, args[0])
		if err != nil {
			return err
		}
		return printJSON(stdout, m)
	}
}

func microvmList(fs *pflag.FlagSet) runner {
	c := newHostCall(fs)
	return func(args []string, stdout, stderr io.Writer) error {
		if err := c.check(args, 0); err != nil {
			return err
		}
		cl, err := c.dial()
		if err != nil {
			return err
		}
		ctx, cancel := withTimeout()
		defer cancel()
		ms, err := cl.MicroVMs(ctx)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "NAME\tSTATE\tADDRESSES\tCPU\tMEMORY")
		for _, m := range ms {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\n", m.Name, m.State, strings.Join(m.Addresses, ","), m.CPU, m.Memory)
		}
		return w.Flush()
	}
}

// microvmLifecycle is stop or start: it asks the host and prints the microVM as it is after.
func microvmLifecycle(verb string) binder {
	return func(fs *pflag.FlagSet) runner {
		c := newHostCall(fs)
		return func(args []string, stdout, _ io.Writer) error {
			if err := c.check(args, 1); err != nil {
				return err
			}
			cl, err := c.dial()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), hostCallTimeout)
			defer cancel()
			act := func(ctx context.Context, name string) (hostapi.MicroVM, error) {
				return cl.StopMicroVM(ctx, name, hostapi.StopRequest{})
			}
			if verb == "start" {
				act = cl.StartMicroVM
			}
			m, err := act(ctx, args[0])
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(stdout, "%s %s: %s\n", verb, m.Name, m.State)
			return printJSON(stdout, m)
		}
	}
}

func microvmDelete(fs *pflag.FlagSet) runner {
	c := newHostCall(fs)
	return func(args []string, stdout, stderr io.Writer) error {
		if err := c.check(args, 1); err != nil {
			return err
		}
		cl, err := c.dial()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), hostCallTimeout)
		defer cancel()
		if err := cl.DeleteMicroVM(ctx, args[0]); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "deleted %s\n", args[0])
		return nil
	}
}
