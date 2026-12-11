package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/garamsh/mvmd/lib/identity"
	"github.com/garamsh/mvmd/lib/machineapi"
	"github.com/garamsh/mvmd/lib/routeapi"
)

// The signer's refusals, as SignerSocket reads its answers.
var (
	// errSignerRefused is a token or a renewal the signer refused: 401 or 403.
	errSignerRefused = errors.New("the signer refused the request")
	// errSignerInvalid is a request the signer answered 400: it is malformed.
	errSignerInvalid = errors.New("the signer refused a malformed request")
)

// maxSignerAnswer bounds an answer of the signer.
const maxSignerAnswer = 1 << 20

// register spends a registration token for a caller certificate at the signer, within the
// registrations a source and every source together may make.
func (s *Server) register(r *http.Request) (int, any, error) {
	now, src := s.o.Now(), source(r.RemoteAddr)
	if !s.registrations.allow(src, sourceBurst, now) || !s.registrations.allow(allSources, registrationsBurst, now) {
		s.o.Log.Warn("refused a registration: too many", "source", src)
		return 0, nil, refuse(http.StatusTooManyRequests, machineapi.CodeRateLimited, "too many registrations from this address")
	}
	var req machineapi.RegisterRequest
	if err := decode(r, &req); err != nil {
		return 0, nil, err
	}
	issued, err := s.o.Signer.RegisterCaller(r.Context(), req.Token, req.CSR)
	if errors.Is(err, errSignerRefused) {
		s.o.Log.Warn("refused a registration: the signer refused the token", "token_nonce", identity.CallerTokenNonce(req.Token))
		return 0, nil, refuse(http.StatusForbidden, machineapi.CodeTokenRefused, "the registration token is not valid, or was spent or has expired")
	}
	if err != nil {
		return 0, nil, s.signerError(err)
	}
	s.o.Log.Info("registered a caller", "serial", issued.Serial)
	return http.StatusOK, credential(issued), nil
}

// renew passes a renewal the caller signed with its current certificate, which the request's own
// certificate has already authenticated as a caller's.
func (s *Server) renew(r *http.Request) (machineapi.Credential, error) {
	var req machineapi.RenewRequest
	if err := decode(r, &req); err != nil {
		return machineapi.Credential{}, err
	}
	issued, err := s.o.Signer.RenewCaller(r.Context(), req.Signed)
	if errors.Is(err, errSignerRefused) {
		return machineapi.Credential{}, refuse(http.StatusForbidden, machineapi.CodeForbidden, "the signer refused the renewal: %v", err)
	}
	if err != nil {
		return machineapi.Credential{}, s.signerError(err)
	}
	return credential(issued), nil
}

// credential is the signer's certificate as the API answers it, its end read from the certificate,
// as the second the certificate holds.
func credential(issued identity.Issued) machineapi.Credential {
	notAfter := issued.NotAfter
	if c, err := x509.ParseCertificate(issued.Certificate); err == nil {
		notAfter = c.NotAfter
	}
	return machineapi.Credential{Certificate: issued.Certificate, NotAfter: notAfter}
}

// signerError answers the signer's other refusals as the API names them, and any failure as one
// that names nothing of it.
func (s *Server) signerError(err error) error {
	switch {
	case errors.Is(err, identity.ErrCallerNotDue):
		return refuse(http.StatusConflict, machineapi.CodeNotDue, "%v", err)
	case errors.Is(err, errSignerInvalid):
		return refuse(http.StatusBadRequest, machineapi.CodeInvalid, "%v", err)
	}
	s.o.Log.Error("the signer failed", "err", err.Error())
	return refuse(http.StatusServiceUnavailable, machineapi.CodeUnavailable, "the signer cannot answer now")
}

// SignerSocket is the signer on the same host, reached over its unix socket.
type SignerSocket struct {
	http *http.Client
}

// NewSignerSocket returns the signer listening on the unix socket at path.
func NewSignerSocket(path string) *SignerSocket {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}
	return &SignerSocket{http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialContext: dial}}}
}

// RegisterCaller spends a caller's registration token for the certificate of the key csr is the
// request of.
func (c *SignerSocket) RegisterCaller(ctx context.Context, token string, csr []byte) (identity.Issued, error) {
	b, err := json.Marshal(identity.CallerRegistration{Token: token, CSR: csr})
	if err != nil {
		return identity.Issued{}, err
	}
	return c.issued(ctx, "/v1/caller-register", b)
}

// RenewCaller passes a renewal the caller signed with its current certificate.
func (c *SignerSocket) RenewCaller(ctx context.Context, signed []byte) (identity.Issued, error) {
	return c.issued(ctx, "/v1/caller-renew", signed)
}

// Authorities are the signer's authorities, the operator authority that issues callers' certificates
// among them.
func (c *SignerSocket) Authorities(ctx context.Context) (identity.Authorities, error) {
	status, raw, err := c.call(ctx, http.MethodGet, "/v1/ca", nil)
	if err != nil {
		return identity.Authorities{}, err
	}
	if status/100 != 2 {
		return identity.Authorities{}, fmt.Errorf("the signer answered %d: %s", status, bytes.TrimSpace(raw))
	}
	var out identity.Authorities
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Operator) == 0 {
		return identity.Authorities{}, fmt.Errorf("the signer's authorities answer is not one: %s", bytes.TrimSpace(raw))
	}
	return out, nil
}

// call sends the request to the signer and returns its status and at most maxSignerAnswer bytes
// of its answer.
func (c *SignerSocket) call(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://signer"+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSignerAnswer))
	return resp.StatusCode, raw, err
}

func (c *SignerSocket) issued(ctx context.Context, path string, body []byte) (identity.Issued, error) {
	status, raw, err := c.call(ctx, http.MethodPost, path, body)
	if err != nil {
		return identity.Issued{}, err
	}
	msg := bytes.TrimSpace(raw)
	switch {
	case status == http.StatusForbidden || status == http.StatusUnauthorized:
		return identity.Issued{}, fmt.Errorf("%w: %s", errSignerRefused, msg)
	case status == http.StatusBadRequest:
		return identity.Issued{}, fmt.Errorf("%w: %s", errSignerInvalid, msg)
	case status == http.StatusConflict && bytes.Contains(msg, []byte(identity.ErrCallerNotDue.Error())):
		return identity.Issued{}, fmt.Errorf("%w: %s", identity.ErrCallerNotDue, msg)
	case status/100 != 2:
		return identity.Issued{}, fmt.Errorf("the signer answered %d: %s", status, msg)
	}
	var out identity.Issued
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Certificate) == 0 {
		return identity.Issued{}, fmt.Errorf("the signer's certificate answer is not one: %s", msg)
	}
	return out, nil
}

// callerTrust is what the host's proxy checks a client of a caller-only service against: the
// authority the signer issues callers' certificates from, and the serials and callers the
// revocation list the Machine API checks its callers against revokes, as orch gives its proxies
// (ADR 0082 item 4).
func (s *Server) callerTrust(ctx context.Context) (*routeapi.CallerTrust, error) {
	if s.o.Revocations == nil {
		return nil, errors.New("this host checks callers against no revocation list")
	}
	list, err := s.o.Revocations.Current(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the revocation list: %w", err)
	}
	auth, err := s.o.Signer.Authorities(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the signer's authorities: %w", err)
	}
	authorities := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth.Operator})
	return &routeapi.CallerTrust{Authorities: string(authorities), Serials: list.Serials, Revoked: list.Callers}, nil
}
