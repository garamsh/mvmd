package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/garamsh/mvmd/egress/internal/ca"
)

// alpn is the one application protocol the gateway offers on either side of a connection it opens
// TLS in: HTTP/1.1, so that it reads each request as one message (docs/architecture/naru/egress.md).
var alpn = []string{"http/1.1"}

// bufferedConn is a connection whose reads come first from what the gateway already buffered of it.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// intercept opens TLS inside a CONNECT to a destination the workspace's CA was made for (ADR 0081
// item 13). It opens TLS upstream first, verifying the destination's certificate for its host
// against the gateway's roots, and refuses the CONNECT when that fails. Only then does it answer the
// workspace and take its TLS with a leaf for the host from a, and carry what each side sends,
// unchanged, to the other.
func (g *Gateway) intercept(c, up net.Conn, a *ca.CA, rec record) {
	ctx, cancel := context.WithTimeout(g.ctx, requestTimeout)
	defer cancel()
	upTLS := tls.Client(up, &tls.Config{ServerName: rec.host, RootCAs: g.conf.Roots, NextProtos: alpn, MinVersion: tls.VersionTLS12})
	if err := upTLS.HandshakeContext(ctx); err != nil {
		var unverified *tls.CertificateVerificationError
		if errors.As(err, &unverified) {
			g.refuse(c, rec, refusal{http.StatusBadGateway, "the destination's certificate did not verify for its host"})
		} else {
			g.refuse(c, rec, refusal{http.StatusBadGateway, "TLS with the destination failed"})
		}
		return
	}
	leaf, err := a.Leaf(rec.host, rec.port, time.Now())
	if err != nil {
		g.refuse(c, rec, refusal{http.StatusInternalServerError, "the workspace's CA could not issue a certificate for the host"})
		return
	}
	if _, err := io.WriteString(c, established); err != nil {
		return
	}
	in := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: alpn, MinVersion: tls.VersionTLS12})
	if err := in.HandshakeContext(ctx); err != nil {
		g.conf.Log.Warn("egress tunnel", append(rec.attrs(), "outcome", "failed", "reason", "the workspace's TLS handshake failed")...)
		return
	}
	sent, received := tunnel(in, in, upTLS)
	g.conf.Log.Info("egress tunnel", append(rec.attrs(), "outcome", "intercepted", "bytesSent", sent, "bytesReceived", received)...)
}
