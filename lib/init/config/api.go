package config

import (
	"net/netip"
	"path"
)

func (v *validation) api(spec Spec) {
	a := spec.API
	if a == nil {
		return
	}
	if ap, err := netip.ParseAddrPort(a.ListenAddr()); err != nil || ap.Port() == 0 {
		v.fail("spec.api.listen", "must be an IP address and a port, such as %s, got %q", DefaultAPIListen, a.ListenAddr())
	}
	// A Node whose signer issues it its certificate serves the signer's pair and pool, so it is
	// given neither a pair nor an authority by hand (naru ADR 0133).
	if spec.ServesSignerPair() {
		for _, f := range []struct{ field, value string }{
			{"spec.api.clientCA", a.ClientCA}, {"spec.api.certificate", a.Certificate},
			{"spec.api.key", a.Key}, {"spec.api.keyFile", a.KeyFile},
		} {
			if f.value != "" {
				v.fail(f.field, "must not be set on a Node with spec.signer.nodeNames: remove spec.api.clientCA, certificate, "+
					"key and keyFile, and the Node API serves the pair and trusts the authorities the Node's signer issues")
			}
		}
		return
	}
	v.clientCA(a.ClientCA)
	v.apiPair(a)
}

// clientCA checks spec.api.clientCA, the PEM of an authority.
func (v *validation) clientCA(data string) {
	if ca, err := parseCertificate(data); err != nil {
		v.fail("spec.api.clientCA", "%v", err)
	} else if !ca.IsCA {
		v.fail("spec.api.clientCA", "is not a certificate authority")
	}
}

func (v *validation) apiPair(a *API) {
	cert, err := parseCertificate(a.Certificate)
	if err != nil {
		v.fail("spec.api.certificate", "%v", err)
	}
	if a.Key != "" && a.KeyFile != "" {
		v.fail("spec.api.keyFile", "must not be set beside spec.api.key: give the key or the path of its file, not both")
		return
	}
	if a.KeyFile != "" {
		if !path.IsAbs(a.KeyFile) || path.Clean(a.KeyFile) != a.KeyFile {
			v.fail("spec.api.keyFile", "must be a clean absolute path, got %q", a.KeyFile)
		}
		return
	}
	key, err := parseKey(a.Key)
	switch {
	case err != nil:
		v.fail("spec.api.key", "%v", err)
	case cert != nil && !publicKeysEqual(key.Public(), cert.PublicKey):
		v.fail("spec.api.key", "does not match spec.api.certificate")
	}
}
