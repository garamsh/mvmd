// Package hostcli is the harness's client of a host's API for the calls naructl has no command for
// (snapshot, resume, networks, the tunnel): lib/hostapi's client over mutual TLS as a person the
// signer issued (naru ADR 0125 item 7), as naructl reaches a host with --identity.
package hostcli

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/garamsh/naru/lib/hostapi"
	"github.com/garamsh/naru/tooling/qemu/internal/node"
)

// New returns a client of the host API at the person's endpoint, presenting the person's certificate
// and trusting the authority p.HostCA names, for the name p.ServerName or the endpoint's address. A
// person file that does not open is reported without its text.
func New(p node.Person) (*hostapi.Client, error) {
	return Dial(p, "")
}

// Dial is New with the endpoint replaced by endpoint, "127.0.0.1:port", when it is not empty: a
// host the harness reaches through a forward other than the person's.
func Dial(p node.Person, endpoint string) (*hostapi.Client, error) {
	if endpoint == "" {
		endpoint = p.Endpoint
	}
	who, err := p.Open()
	if err != nil {
		return nil, errors.New(p.File + ": the person file does not open with its passphrase")
	}
	ca, err := os.ReadFile(p.HostCA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New(p.HostCA + ": the authority holds no certificate")
	}
	pair := tls.Certificate{Certificate: [][]byte{who.Cert.Raw}, PrivateKey: who.Key, Leaf: who.Cert}
	hc := &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}, ServerName: p.ServerName},
			DisableKeepAlives: true,
		},
	}
	return hostapi.NewClient("https://"+endpoint, hc), nil
}
