package layout

// apiSpec is spec.api as docs/architecture/naru/config.md names it. listen is left out: init serves on
// its default.
type apiSpec struct {
	ClientCA    string `yaml:"clientCA,omitempty"`
	Certificate string `yaml:"certificate,omitempty"`
	// KeyFile is the path of the serving key on the Node.
	KeyFile string `yaml:"keyFile,omitempty"`
	// RevocationPublicKey is the PEM of the key that signs the revocation list the API checks its
	// clients against (spec.api.revocationPublicKey).
	RevocationPublicKey string `yaml:"revocationPublicKey,omitempty"`
}

// specAPI is the Node's spec.api. A Node whose signer issues it its pair serves that pair and trusts
// the signer's pool (naru ADR 0125), so spec.api names neither. A joined host serves the certificate its
// host API has, whose key is the one the host made, which stays in its file. Any other Node serves
// no Node API: specAPI is nil.
func (n Node) specAPI() *apiSpec {
	var a *apiSpec
	switch {
	case n.Host != nil && n.Host.APIClientCA != "":
		a = &apiSpec{ClientCA: n.Host.APIClientCA, Certificate: n.Host.Certificate, KeyFile: n.Host.KeyFile}
	case n.signerPair():
		a = &apiSpec{}
	default:
		return nil
	}
	a.RevocationPublicKey = n.revocationKey()
	return a
}
