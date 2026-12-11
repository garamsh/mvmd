package command

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/spf13/pflag"

	"github.com/garamsh/mvmd/naructl/internal/client"
)

// signerFlags are the flags of a command that calls the signer: --socket reaches it on this
// host, and --config, or --host-ca as the command's person, with --endpoint reaches it through a
// Node's API, whose admin role forwards /v1/signer to it (naru ADR 0126).
type signerFlags struct {
	socket, config, endpoint, serverName, hostCA *string
	// person and pass are the command's person file and its passphrase file, and personFlag the
	// person file's flag; the person presents its certificate to the Node API with --host-ca.
	person, pass *string
	personFlag   string
}

// addSignerFlags adds the flags of signerFlags. personFlag names the command's flag of the person
// file it acts as, whose certificate it presents to a Node's API with --host-ca, and person and
// pass are that flag and its passphrase file; with personFlag empty the command reaches the
// signer by --socket or --config alone.
func addSignerFlags(fs *pflag.FlagSet, personFlag string, person, pass *string) signerFlags {
	empty := ""
	s := signerFlags{
		socket:     fs.String("socket", "", "naru-signer's unix socket, for a command run on its host"),
		config:     fs.String("config", "", "an admin's Node API client file, of an authority a naructl before gen api-ca was removed made, to reach the signer through a Node's API"),
		endpoint:   fs.String("endpoint", "", "with --config or --host-ca, the Node that runs the signer: an IP address with or without a port (default the client file's first endpoint)"),
		serverName: serverNameFlag(fs),
		hostCA:     &empty, person: person, pass: pass, personFlag: personFlag,
	}
	if personFlag != "" {
		s.hostCA = fs.String("host-ca", "", "in place of --config, reach the signer through the Node API of --endpoint as --"+personFlag+": the authority the Node's certificate chains to, PEM (naructl signer ca --authority host)")
	}
	return s
}

// check refuses a command given none of --socket, --config and --host-ca, or more than one, and
// --endpoint without a Node's API.
func (s signerFlags) check(fs *pflag.FlagSet) error {
	return checkSignerRoute(fs, s.personFlag)
}

// checkSignerRoute is check for the flags of signerFlags and eachSigner.
func checkSignerRoute(fs *pflag.FlagSet, personFlag string) error {
	set := setFlags(fs)
	routes := []string{"socket", "config"}
	if personFlag != "" {
		routes = append(routes, "host-ca")
	}
	var given []string
	for _, r := range routes {
		if set[r] {
			given = append(given, "--"+r)
		}
	}
	switch {
	case len(given) > 1:
		return fmt.Errorf("%s are alternatives: give one", strings.Join(given, " and "))
	case len(given) == 0:
		last := len(routes) - 1
		return fmt.Errorf("--%s or --%s is required", strings.Join(routes[:last], ", --"), routes[last])
	case set["host-ca"]:
		return require(fs, personFlag, "passphrase-file", "endpoint")
	case set["config"]:
		return nil
	}
	if set["endpoint"] || set["server-name"] {
		return errors.New("--endpoint and --server-name reach a Node's API: give them with --config or --host-ca")
	}
	return nil
}

// signerCall sends body to the signer and returns the answer's body, or the signer's refusal.
func signerCall(to signerFlags, method, path string, body []byte) ([]byte, error) {
	return signerDo(to, method, path, body, nil)
}

// signerDo is signerCall with request headers, for the endpoint that takes its request on a GET.
// path is the signer's own, /v1/<name>.
func signerDo(to signerFlags, method, path string, body []byte, header map[string]string) ([]byte, error) {
	if *to.config != "" || *to.hostCA != "" {
		return signerThroughNode(to, method, path, body, header)
	}
	where := "the signer at " + *to.socket
	hc := &http.Client{
		Timeout: callTimeout,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", *to.socket)
		}},
	}
	req, err := http.NewRequest(method, "http://naru-signer"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s refused (%s): %s", where, resp.Status, strings.TrimSpace(string(answer)))
	}
	return answer, nil
}

// signerThroughNode sends the request through a Node's API, the one client for it, as the client
// file or as the command's person.
func signerThroughNode(to signerFlags, method, path string, body []byte, header map[string]string) ([]byte, error) {
	var f client.File
	var err error
	if *to.config != "" {
		f, err = client.LoadFile(*to.config)
	} else {
		f, err = personClientFile(*to.person, *to.pass, *to.hostCA, *to.endpoint)
	}
	if err != nil {
		return nil, err
	}
	c, err := client.Dial(f, *to.endpoint, *to.serverName)
	if err != nil {
		return nil, err
	}
	where := "the signer through " + c.URL() + client.SignerPath
	ctx, cancel := withTimeout()
	defer cancel()
	answer, err := c.Signer(ctx, method, path, header, body)
	var refused *client.StatusError
	if errors.As(err, &refused) {
		return nil, fmt.Errorf("%s refused (%d %s): %s", where, refused.Status, http.StatusText(refused.Status), refused.Message)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	return answer, nil
}
