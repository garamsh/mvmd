package orchd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/garamsh/mvmd/lib/atomicfile"
	"github.com/garamsh/mvmd/lib/identity"
)

// DefaultHostAuthorityInterval is how often a member reads its signer's host authority again.
const DefaultHostAuthorityInterval = time.Minute

// hostAuthorityTimeout bounds one read of the signer's authorities, so a signer that does not
// answer delays a member's start by no more than this.
const hostAuthorityTimeout = 10 * time.Second

// AuthoritySource is the local signer's GET /v1/ca.
type AuthoritySource interface {
	Authorities(ctx context.Context) (identity.Authorities, error)
}

// hostAuthority keeps the local signer's host authority in the file the API verifies its callers
// against beside --ca and the store (ADR 0097).
type hostAuthority struct {
	src  AuthoritySource
	key  ed25519.PublicKey
	file string
	log  *slog.Logger
	// failed is the last failure logged, so a failure that repeats is logged once.
	failed string
}

// take writes to file the host authority the signer answers, when the revocation key signed it
// and it is a self-signed authority (identity.SignedHostAuthority), in place of what the file held:
// the file holds the signer's host authority as the signer last answered it and no other. An
// answer that cannot be had, carries no signature or does not verify changes nothing.
func (h *hostAuthority) take(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, hostAuthorityTimeout)
	defer cancel()
	offered, err := h.src.Authorities(ctx)
	if err != nil {
		return fmt.Errorf("read the signer's authorities: %w", err)
	}
	if len(offered.HostSignature) == 0 {
		return errors.New("the signer's host authority carries no signature (a signer before naru ADR 0136)")
	}
	c, err := identity.SignedHostAuthority(h.key, offered)
	if err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	held, err := os.ReadFile(h.file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if bytes.Equal(held, pemBytes) {
		return nil
	}
	if err := atomicfile.Write(h.file, pemBytes, 0o644); err != nil {
		return err
	}
	h.log.Info("the member verifies its callers against its signer's host authority", "authority", c.Subject.CommonName, "not_after", c.NotAfter, "replaced", len(held) > 0, "file", h.file)
	return nil
}

// report logs a failure of take once until it changes or a take succeeds.
func (h *hostAuthority) report(err error) {
	switch {
	case err == nil && h.failed != "":
		h.log.Info("the member reads its signer's host authority again", "file", h.file)
		h.failed = ""
	case err != nil && err.Error() != h.failed:
		h.log.Warn("the member keeps the host authority it held: a host's certificate is verified against that and --ca alone", "err", err.Error(), "file", h.file)
		h.failed = err.Error()
	}
}

// run takes the host authority every interval until ctx ends.
func (h *hostAuthority) run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := h.take(ctx); ctx.Err() == nil {
			h.report(err)
		}
	}
}
