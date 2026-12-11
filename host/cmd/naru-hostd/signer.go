package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/garamsh/naru/host/internal/api"
	"github.com/garamsh/naru/lib/identity"
)

// signerFlags are the flags init writes to tell hostd of the signer the host runs (naru ADR 0129).
// nodeSet is whether --signer-node was given, empty or not.
type signerFlags struct {
	node, restore, bundle, unknown string
	nodeSet                        bool
}

// set reports whether any of the flags was given.
func (f signerFlags) set() bool {
	return f.nodeSet || f.node != "" || f.restore != "" || f.bundle != "" || f.unknown != ""
}

// signerNode is what a reset knows of the signer the host runs, from the flags init writes (ADR
// 0129): the Node's metadata.name when it runs one, spec.signer.restore's authorisation and bundle
// and, in maintenance mode, why init could not tell. It is nil only when no signer flag was given.
// A signer flag without a name fails closed, as a host that cannot tell: a check against an empty
// name would be no check.
func signerNode(f signerFlags) *api.SignerNode {
	switch {
	case !f.set():
		return nil
	case f.unknown != "":
		return &api.SignerNode{Unknown: f.unknown}
	case f.node == "":
		return &api.SignerNode{Unknown: "init gave a signer flag but no --signer-node name"}
	}
	n := &api.SignerNode{Name: f.node}
	if f.restore != "" || f.bundle != "" {
		n.Restore = func() (api.SignerRestore, error) { return readRestore(f.restore, f.bundle) }
	}
	return n
}

// readRestore reads spec.signer.restore as init wrote it: the restore request in the authorisation
// file, when it expires, and the SHA-256 of the sealed bundle in bundleFile, which holds its base64
// text as naru-signer restore reads it. It does not verify the signature: the signer does when it
// restores, and a reset only asks whether the host would restore it at its next boot.
func readRestore(authorisationFile, bundleFile string) (api.SignerRestore, error) {
	var r api.SignerRestore
	data, err := os.ReadFile(authorisationFile)
	if err != nil {
		return r, err
	}
	action, body, err := identity.ReadRequest(data)
	if err != nil {
		return r, err
	}
	if action != identity.ActionRestore {
		return r, fmt.Errorf("it is a request to %s, not to %s", action, identity.ActionRestore)
	}
	if err := json.Unmarshal(body, &r.Request); err != nil {
		return r, fmt.Errorf("its body is not a restore request: %w", err)
	}
	if r.ExpiresAt, err = identity.RequestExpiry(data); err != nil {
		return r, err
	}
	text, err := os.ReadFile(bundleFile)
	if err != nil {
		return r, fmt.Errorf("the bundle: %w", err)
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
	if err != nil {
		return r, fmt.Errorf("the bundle holds no base64 text: %w", err)
	}
	sum := sha256.Sum256(sealed)
	r.BundleSHA256 = hex.EncodeToString(sum[:])
	return r, nil
}
