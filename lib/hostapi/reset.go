package hostapi

import (
	"context"
	"net/http"
)

// The scopes of a reset (naru ADR 0082). A scope is what the reset removes from the host's data disk,
// where the host keeps its stored configuration, its identity and its state.
const (
	// ResetStore removes the stored configuration: the host runs its base again, as revision 0.
	ResetStore = "store"
	// ResetData removes everything on the data disk except the stored configuration, the system
	// extensions and the host's identity (naru ADR 0129).
	ResetData = "data"
	// ResetAll blanks the data disk: the host formats it again on its next boot, as on its first.
	ResetAll = "all"
)

// The Codes of the 409s a reset is refused with.
const (
	// CodeRevokedPair is a reset of scope all while the pair the host's configuration names, which
	// serves again once the disk is blanked, is revoked (naru ADR 0082, naru ADR 0129): the host would be
	// refused its own clients after it rebooted.
	CodeRevokedPair = "revoked-pair"
	// CodeSignerRestore is a reset of scope data of a host that runs the signer, whose configuration
	// holds no spec.signer.restore that names the host and has not expired (naru ADR 0129): the reset
	// clears the signer's directory, and the host comes back only by restoring it.
	CodeSignerRestore = "signer-restore"
	// CodeSignerHost is a reset of scope all of a host that runs the signer, which is re-installed
	// from the release disks instead, or a reset of scope data or all of a host in maintenance mode
	// whose seed cannot be read, so it cannot tell whether it runs the signer (naru ADR 0129).
	CodeSignerHost = "signer-host"
)

// ResetRequest is the body of POST /v1/reset. Confirm must be the host's ID, which GET
// /v1/maintenance and the host's enrollment name, so that a reset aimed at the wrong host is refused.
type ResetRequest struct {
	Scope   string `json:"scope"`
	Confirm string `json:"confirm"`
}

// ResetResponse is the 202 the host answers a reset with: the reset is recorded and the host is
// rebooting to carry it out.
type ResetResponse struct {
	Scope string `json:"scope"`
}

// Maintenance is the body of GET /v1/maintenance, which only a host in maintenance mode serves: the
// host's ID, which a reset confirms, and why the boot was refused.
type Maintenance struct {
	HostID string `json:"hostId"`
	Reason string `json:"reason"`
}

// Reset asks the host to reset its disk by scope and reboot. The host answers once the request is
// recorded and before it reboots, and carries the reset out at its next boot, before it reads its
// stored configuration.
func (c *Client) Reset(ctx context.Context, r ResetRequest) (ResetResponse, error) {
	var out ResetResponse
	err := c.do(ctx, http.MethodPost, "/v1/reset", r, &out)
	return out, err
}

// Maintenance returns what a host in maintenance mode reports. A host that is not in it answers 404.
func (c *Client) Maintenance(ctx context.Context) (Maintenance, error) {
	var m Maintenance
	err := c.do(ctx, http.MethodGet, "/v1/maintenance", nil, &m)
	return m, err
}
