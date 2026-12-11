package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/garamsh/mvmd/egress/internal/ca"
	"github.com/garamsh/mvmd/lib/egressapi"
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
// workspace and take its TLS with a leaf for the host from a, read one request, which goes to the
// CONNECT's host or is refused, and relay it with the secrets put in (item 7). The upstream
// connection carries that one request; the workspace sends its next one in a CONNECT of its own.
func (g *Gateway) intercept(c, up net.Conn, ws egressapi.Allowed, a *ca.CA, rec record) {
	upTLS, r := g.upstreamTLS(up, rec.host)
	if upTLS == nil {
		g.refuse(c, rec, r)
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
	ctx, cancel := context.WithTimeout(g.ctx, requestTimeout)
	defer cancel()
	in := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: alpn, MinVersion: tls.VersionTLS12})
	if err := in.HandshakeContext(ctx); err != nil {
		g.conf.Log.Warn("egress tunnel", append(rec.attrs(), "outcome", "failed", "reason", "the workspace's TLS handshake failed")...)
		return
	}
	g.conf.Log.Info("egress tunnel", append(rec.attrs(), "outcome", "intercepted")...)

	_ = in.SetReadDeadline(time.Now().Add(requestTimeout))
	limited := &io.LimitedReader{R: in, N: maxRequestHeader}
	req, err := http.ReadRequest(bufio.NewReader(limited))
	if err != nil {
		if !errors.Is(err, io.EOF) {
			g.refuse(in, rec, refusal{http.StatusBadRequest, "the request could not be read as HTTP"})
		}
		return
	}
	rec.method = req.Method
	if host, port, ok := authority(req.Host, 443); !ok || host != rec.host || port != rec.port {
		g.refuse(in, rec, refusal{http.StatusMisdirectedRequest, "the request's host is not the host of its CONNECT"})
		return
	}
	_ = in.SetReadDeadline(time.Time{})
	limited.N = math.MaxInt64
	g.relay(in, req, upTLS, ws, destination{rec.host, rec.port, true}, rec)
	_ = in.CloseWrite()
}

// upstreamTLS opens TLS over up to host, verifying its certificate for host against the gateway's
// roots, and offering HTTP/1.1 alone. It returns nil and the refusal when that fails.
func (g *Gateway) upstreamTLS(up net.Conn, host string) (*tls.Conn, refusal) {
	ctx, cancel := context.WithTimeout(g.ctx, requestTimeout)
	defer cancel()
	t := tls.Client(up, &tls.Config{ServerName: host, RootCAs: g.conf.Roots, NextProtos: alpn, MinVersion: tls.VersionTLS12})
	if err := t.HandshakeContext(ctx); err != nil {
		if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
			return nil, refusal{http.StatusBadGateway, "the destination's certificate did not verify for its host"}
		}
		return nil, refusal{http.StatusBadGateway, "TLS with the destination failed"}
	}
	return t, refusal{}
}

// authority returns the host, lowercased, and the port of a Host header's value, port def when it
// names none.
func authority(h string, def uint16) (string, uint16, bool) {
	if !strings.Contains(h, ":") || strings.HasSuffix(h, "]") {
		h = strings.Trim(h, "[]")
		return strings.ToLower(h), def, h != ""
	}
	return splitAuthority(h)
}
