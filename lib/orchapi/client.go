package orchapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/garamsh/mvmd/lib/identity"
)

// maxBody bounds what the client reads from an answer.
const maxBody = 64 << 20

// Client calls orch's API.
type Client struct {
	base *url.URL
	http *http.Client
}

// New returns a client of the orch at base, an https URL, that sends requests through hc.
func New(base string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("orch URL %q is not an https URL", base)
	}
	return &Client{base: u, http: hc}, nil
}

// HTTPClient returns an HTTP client with a timeout that dials with conf.
func HTTPClient(conf *tls.Config, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: conf}}
}

// TrustCA returns a TLS config that trusts the CAs in pool and presents cert when it is not nil.
func TrustCA(pool *x509.CertPool, cert *tls.Certificate) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
	if cert != nil {
		c.Certificates = []tls.Certificate{*cert}
	}
	return c
}

// PinCA returns a TLS config that trusts orch when the chain it presents holds an authority that
// caSHA256 (hex) pins, and the leaf verifies against that authority and names host, a DNS name or an
// IP address, which is the host of orch's URL. The pin is the SHA-256 of the authority's
// SubjectPublicKeyInfo (KeyPin), so it holds across the signer's re-signing of the authority under
// its key (naru ADR 0122); every certificate of the chain with a pinned authority's subject and key is a
// root. A pin that is the SHA-256 of a certificate's DER, the form before naru ADR 0122, is refused with
// the fix. The host is checked by name
// because every certificate the authority issues carries the server EKU, so the chain alone would
// also accept a host's own certificate. It checks no revocation, because its callers hold no
// revocation key. It presents cert when it is not nil. The built-in verification is replaced by
// that check.
func PinCA(caSHA256, host string, cert *tls.Certificate) (*tls.Config, error) {
	want, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(caSHA256), ":", ""))
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("the CA fingerprint is not 64 hex digits")
	}
	c := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("orch presented no certificate")
		}
		pool, ok := PinnedRoots(want, cs.PeerCertificates[1:])
		if !ok {
			return PinError(want, cs.PeerCertificates[1:])
		}
		return identity.PeerCheck{Roots: pool, Usage: x509.ExtKeyUsageServerAuth, Names: []string{host}}.VerifyConnection(cs)
	}
	if cert != nil {
		c.Certificates = []tls.Certificate{*cert}
	}
	return c, nil
}

// KeyPin is the hex SHA-256 of cert's SubjectPublicKeyInfo: the pin of its authority, which holds
// for every certificate of the authority's key (naru ADR 0122).
func KeyPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// PinnedRoots is the pool of the certificates of chain that are of an authority pin names: one whose
// key's SHA-256 is pin, and every certificate with the same subject and key. ok is false when none
// is, and PinError then says why.
func PinnedRoots(pin []byte, chain []*x509.Certificate) (*x509.CertPool, bool) {
	type authority struct{ subject, key string }
	pinned := map[authority]bool{}
	for _, p := range chain {
		if key := sha256.Sum256(p.RawSubjectPublicKeyInfo); bytes.Equal(key[:], pin) {
			pinned[authority{string(p.RawSubject), string(p.RawSubjectPublicKeyInfo)}] = true
		}
	}
	pool := x509.NewCertPool()
	for _, p := range chain {
		if pinned[authority{string(p.RawSubject), string(p.RawSubjectPublicKeyInfo)}] {
			pool.AddCert(p)
		}
	}
	return pool, len(pinned) > 0
}

// PinError is why PinnedRoots found no authority of chain for pin. A pin that is the SHA-256 of one
// of chain's certificates is named as such, with the fix: only the certificate in hand tells it from
// another key's pin.
func PinError(pin []byte, chain []*x509.Certificate) error {
	for _, p := range chain {
		if sum := sha256.Sum256(p.Raw); bytes.Equal(sum[:], pin) {
			return errors.New("the pin of orch's authority (--orch-ca-sha256, spec.host.orch.caSHA256 or spec.join.orch.caSHA256) " +
				"is the SHA-256 of the authority's certificate, which is no longer accepted: use the `key SHA-256` that " +
				"`naructl signer ca` prints for the orch authority. On a running host, `naructl apply --mode reboot` a patch " +
				"of spec.host.orch.caSHA256; for a new host, render the seed or the profile again")
		}
	}
	return errors.New("orch's chain holds no authority with the pinned key")
}

func (c *Client) do(ctx context.Context, method, path string, headers map[string]string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	path, query, _ := strings.Cut(path, "?")
	u := c.base.JoinPath(path)
	u.RawQuery = query
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode}
		if json.Unmarshal(raw, e) != nil || e.Message == "" {
			e.Message = strings.TrimSpace(string(raw))
		}
		return e
	}
	if rb, ok := out.(*[]byte); ok {
		*rb = raw
		return nil
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// Hosts lists the admitted hosts.
func (c *Client) Hosts(ctx context.Context) ([]Host, error) {
	var out []Host
	return out, c.do(ctx, http.MethodGet, "/v1/hosts", nil, nil, &out)
}

// Pending lists the pending enrollments.
func (c *Client) Pending(ctx context.Context) ([]Pending, error) {
	var out []Pending
	return out, c.do(ctx, http.MethodGet, "/v1/pending", nil, nil, &out)
}

// Enroll sends an enrollment request, proving it holds key, the private half of req's public key,
// as a poll does. It needs no client certificate.
func (c *Client) Enroll(ctx context.Context, req EnrollRequest, key crypto.Signer, now time.Time) (EnrollStatus, error) {
	tv, sig, err := SignProof(key, ProofEnroll, req.HostID, now)
	if err != nil {
		return EnrollStatus{}, err
	}
	var out EnrollStatus
	h := map[string]string{HeaderTime: tv, HeaderSignature: sig}
	return out, c.do(ctx, http.MethodPost, "/v1/enroll", h, req, &out)
}

// PollEnrollment asks for hostID's enrollment, proving it holds the host's key.
func (c *Client) PollEnrollment(ctx context.Context, hostID string, key crypto.Signer, now time.Time) (EnrollStatus, error) {
	tv, sig, err := SignProof(key, ProofPoll, hostID, now)
	if err != nil {
		return EnrollStatus{}, err
	}
	var out EnrollStatus
	h := map[string]string{HeaderTime: tv, HeaderSignature: sig}
	return out, c.do(ctx, http.MethodGet, "/v1/enroll/"+url.PathEscape(hostID), h, nil, &out)
}

// Admit admits a pending host.
func (c *Client) Admit(ctx context.Context, req AdmitRequest) (Host, error) {
	var out Host
	return out, c.do(ctx, http.MethodPost, "/v1/admit", nil, req, &out)
}

// CreateEnrollmentKey makes an enrollment key.
func (c *Client) CreateEnrollmentKey(ctx context.Context, expiresAt time.Time) (EnrollmentKey, error) {
	var out EnrollmentKey
	return out, c.do(ctx, http.MethodPost, "/v1/enrollment-keys", nil, CreateKeyRequest{ExpiresAt: expiresAt}, &out)
}

// RevokeEnrollmentKey revokes the key with id.
func (c *Client) RevokeEnrollmentKey(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/enrollment-keys/"+url.PathEscape(id), nil, nil, nil)
}

// SetLabels replaces a host's region and labels.
func (c *Client) SetLabels(ctx context.Context, hostID string, req SetLabelsRequest) (Host, error) {
	var out Host
	return out, c.do(ctx, http.MethodPut, "/v1/hosts/"+url.PathEscape(hostID)+"/labels", nil, req, &out)
}

// Drain marks the host draining: the groups engine moves its members off it and places nothing on it.
func (c *Client) Drain(ctx context.Context, hostID string) (Host, error) {
	var out Host
	return out, c.do(ctx, http.MethodPost, "/v1/hosts/"+url.PathEscape(hostID)+"/drain", nil, nil, &out)
}

// AbandonHost records the operator's abandonment of a fenced host and has the signer revoke it.
// A repeat of an abandonment retries only the revocation.
func (c *Client) AbandonHost(ctx context.Context, hostID string, r AbandonRequest) (Host, error) {
	var out Host
	return out, c.do(ctx, http.MethodPost, "/v1/hosts/"+url.PathEscape(hostID)+"/abandon", nil, r, &out)
}

// GrantProxy grants the host the proxy role, and RevokeProxy takes it back.
func (c *Client) GrantProxy(ctx context.Context, hostID string) (Host, error) {
	var out Host
	return out, c.do(ctx, http.MethodPost, "/v1/hosts/"+url.PathEscape(hostID)+"/proxy", nil, nil, &out)
}

func (c *Client) RevokeProxy(ctx context.Context, hostID string) (Host, error) {
	var out Host
	return out, c.do(ctx, http.MethodDelete, "/v1/hosts/"+url.PathEscape(hostID)+"/proxy", nil, nil, &out)
}

// Undrain lets the host be placed on again.
func (c *Client) Undrain(ctx context.Context, hostID string) (Host, error) {
	var out Host
	return out, c.do(ctx, http.MethodPost, "/v1/hosts/"+url.PathEscape(hostID)+"/undrain", nil, nil, &out)
}

// Remove deletes an admitted host's record and frees the Machine prefix orch gave it. It does not
// revoke the host's certificate, which only a person's signature does.
func (c *Client) Remove(ctx context.Context, hostID string) error {
	return c.do(ctx, http.MethodDelete, "/v1/hosts/"+url.PathEscape(hostID), nil, nil, nil)
}

// Profile returns the host profile.
func (c *Client) Profile(ctx context.Context) (HostProfile, error) {
	var out HostProfile
	return out, c.do(ctx, http.MethodGet, "/v1/profile", nil, nil, &out)
}

// SetProfile replaces the host profile with yaml, which orch checks before it keeps it.
func (c *Client) SetProfile(ctx context.Context, yaml []byte) error {
	return c.do(ctx, http.MethodPut, "/v1/profile", nil, HostProfile{Profile: yaml}, nil)
}

// Events lists the event log, oldest first.
func (c *Client) Events(ctx context.Context) ([]Event, error) {
	var out []Event
	return out, c.do(ctx, http.MethodGet, "/v1/events", nil, nil, &out)
}

// EventsSince lists the events after the one whose Cursor is after, oldest first; an empty after
// lists the whole log. Orch keeps a bounded log, so a cursor older than its oldest event lists it all.
func (c *Client) EventsSince(ctx context.Context, after string) ([]Event, error) {
	var out []Event
	path := "/v1/events"
	if after != "" {
		path += "?since=" + url.QueryEscape(after)
	}
	return out, c.do(ctx, http.MethodGet, path, nil, nil, &out)
}

// CRL returns the revocation list as the signer signed it.
func (c *Client) CRL(ctx context.Context) ([]byte, error) {
	var out []byte
	return out, c.do(ctx, http.MethodGet, "/v1/crl", nil, nil, &out)
}

// Snapshot asks for an etcd snapshot now.
func (c *Client) Snapshot(ctx context.Context) (SnapshotResult, error) {
	var out SnapshotResult
	return out, c.do(ctx, http.MethodPost, "/v1/snapshot", nil, nil, &out)
}

// LatestSnapshot returns the newest sealed snapshot the member holds, which only the recovery key opens.
func (c *Client) LatestSnapshot(ctx context.Context) ([]byte, error) {
	var out []byte
	return out, c.do(ctx, http.MethodGet, "/v1/snapshots/latest", nil, nil, &out)
}

// Restore sends the plain etcd snapshot in plain to a member started with --restore that holds no
// data, and sha256Hex is its SHA-256 in hex, which the member compares before it restores anything.
func (c *Client) Restore(ctx context.Context, plain io.Reader, sha256Hex string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base.JoinPath("/v1/restore").String(), plain)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(HeaderSnapshotSHA256, sha256Hex)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	e := &Error{Status: resp.StatusCode}
	if json.Unmarshal(raw, e) != nil || e.Message == "" {
		e.Message = strings.TrimSpace(string(raw))
	}
	return e
}

// Heartbeat tells orch the calling host, which the client certificate names, is alive.
func (c *Client) Heartbeat(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/heartbeat", nil, nil, nil)
}

// RenewHost passes orch a renewal the calling host signed with the certificate it connects with,
// and returns the certificate the signer issued under the host's key (naru ADR 0122). A renewal before
// the certificate's last 90 days is an *Error of status 409.
func (c *Client) RenewHost(ctx context.Context, signed []byte) (identity.Issued, error) {
	var out identity.Issued
	return out, c.do(ctx, http.MethodPost, "/v1/hosts/renew", nil, json.RawMessage(signed), &out)
}

// RenewPerson passes orch a renewal the calling person signed with the certificate it connects
// with, for a new key, and returns the certificate the signer issued for that key (naru ADR 0124). A
// renewal before the certificate's last 90 days is an *Error of status 409.
func (c *Client) RenewPerson(ctx context.Context, signed []byte) (identity.Issued, error) {
	var out identity.Issued
	return out, c.do(ctx, http.MethodPost, "/v1/people/renew", nil, json.RawMessage(signed), &out)
}

// RetireHost passes orch a retire the calling host signed with the certificate it connects with,
// which revokes the host's other certificates (naru ADR 0122).
func (c *Client) RetireHost(ctx context.Context, signed []byte) error {
	return c.do(ctx, http.MethodPost, "/v1/hosts/retire", nil, json.RawMessage(signed), nil)
}

// Authorities returns the signer's authorities as orch answers them to a host. They are only as
// trustworthy as the connection: a host reads them only over one PinCA checked (naru ADR 0122).
func (c *Client) Authorities(ctx context.Context) (identity.Authorities, error) {
	var out identity.Authorities
	return out, c.do(ctx, http.MethodGet, "/v1/ca", nil, nil, &out)
}

// RevocationSource returns a source of the signed revocation list that fetches it from orch at
// orchURL over PinCA. Orch answers GET /v1/crl without a client certificate, so none is presented.
func RevocationSource(orchURL, caSHA256 string) (identity.CRLSource, error) {
	u, err := url.Parse(orchURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("the orch URL is not an https URL")
	}
	conf, err := PinCA(caSHA256, u.Hostname(), nil)
	if err != nil {
		return nil, err
	}
	return New(orchURL, HTTPClient(conf, 10*time.Second))
}
