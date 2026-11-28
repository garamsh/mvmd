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
	// A Node whose signer issues it its certificate serves the signer's pair and pool when spec.api
	// names no pair, and a clientCA beside them is an extra (ADR 0125).
	if spec.ServesSignerPair() && a.Certificate == "" && a.Key == "" && a.KeyFile == "" {
		if a.ClientCA != "" {
			v.clientCA(a.ClientCA)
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
