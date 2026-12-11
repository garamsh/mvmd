package client

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/garamsh/mvmd/lib/hostapi"
	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/wire"
)

// PersonFile returns a client file for a person the signer issued a certificate to: the person's
// pair, hostCA as the authority the host's certificate is verified against, and the endpoints, each
// an IP address with a port or without. A host that joined from the install seed takes the pair's
// role from its certificate's unit (naru ADR 0080).
func PersonFile(p identity.Person, hostCA string, endpoints []string) (File, error) {
	if len(endpoints) == 0 {
		return File{}, errors.New("a client file needs at least one endpoint")
	}
	der, err := x509.MarshalPKCS8PrivateKey(p.Key)
	if err != nil {
		return File{}, fmt.Errorf("the person's key: %w", err)
	}
	f := File{
		CA:          hostCA,
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Cert.Raw})),
		Key:         string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	}
	for _, e := range endpoints {
		hostPort, err := AddressPort(e, wire.HostAPIPort)
		if err != nil {
			return File{}, err
		}
		f.Endpoints = append(f.Endpoints, hostPort)
	}
	return f, nil
}

// DialHost returns the host API's client for the host at node, an IP address with or without a
// port; when node is empty it is the file's first endpoint. It speaks TLS 1.3 only, trusts the
// file's authority and presents the file's pair. Nothing is sent until a call. A host that joined
// from the install seed has a certificate that names only its host ID, so serverName is that name
// and the certificate is verified against it instead of the address; empty verifies the address.
func DialHost(f File, node, serverName string) (*hostapi.Client, error) {
	hc, addr, err := mtls(f, node, wire.HostAPIPort, serverName)
	if err != nil {
		return nil, err
	}
	return hostapi.NewClient("https://"+addr, hc), nil
}
