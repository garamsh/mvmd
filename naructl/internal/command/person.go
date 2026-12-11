package command

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/spf13/pflag"

	"github.com/garamsh/mvmd/lib/atomicfile"
	"github.com/garamsh/mvmd/lib/identity"
)

// personNotice is where a command that opens a person file warns that the file is due to renew:
// the stderr Run was given. Run sets it, so the package's tests do not run in parallel.
var personNotice io.Writer = io.Discard

// pendingSuffix names the file beside a person file that holds the new key of a renewal not yet
// answered, so that asking again asks for the same key (naru ADR 0124).
const pendingSuffix = ".renewing"

// warnRenewal tells w when cert, the certificate of the person file at path, is in its last
// identity.PersonRenewWindow at now, or has ended.
func warnRenewal(w io.Writer, path string, cert *x509.Certificate, now time.Time) {
	switch {
	case !now.Before(cert.NotAfter):
		_, _ = fmt.Fprintf(w, "naructl: warning: the certificate of %s ended %s; root issues a new one (naructl operator add), and the recovery key reissues root's own (naructl signer reissue-root)\n",
			path, cert.NotAfter.Format(time.RFC3339))
	case !now.Before(cert.NotAfter.Add(-identity.PersonRenewWindow)):
		_, _ = fmt.Fprintf(w, "naructl: warning: the certificate of %s ends %s; renew it with naructl operator renew --identity %s\n",
			path, cert.NotAfter.Format(time.RFC3339), path)
	}
}

// operatorRenew renews the person file's certificate for a new key made here, through orch or
// straight to the signer, and replaces the file with the new key and certificate under the same
// passphrase (naru ADR 0124). The new key is kept, encrypted, beside the file until the file is
// replaced, so a run whose answer was lost asks again for the same key, which the signer answers
// again; the certificate it renews is revoked from the first answer on.
func operatorRenew(fs *pflag.FlagSet) runner {
	o := newOrchFlags(fs)
	sg := addSignerFlags(fs, "identity", o.id, o.passfn)
	return func(args []string, stdout, stderr io.Writer) error {
		if err := require(fs, "identity", "passphrase-file"); err != nil {
			return err
		}
		set := setFlags(fs)
		viaOrch := set["orch-url"] || set["orch-ca"]
		if viaOrch {
			if err := require(fs, "orch-url", "orch-ca"); err != nil {
				return err
			}
			if set["socket"] || set["config"] || set["host-ca"] {
				return errors.New("--orch-url and --socket, --config or --host-ca are alternatives: give one")
			}
		} else if err := sg.check(fs); err != nil {
			return fmt.Errorf("%w, or --orch-url with --orch-ca", err)
		}
		if err := positional(args, 0); err != nil {
			return err
		}
		pass, err := passphrase(*o.passfn)
		if err != nil {
			return err
		}
		p, err := o.person()
		if err != nil {
			return err
		}
		key, err := pendingKey(*o.id, pass, p)
		if err != nil {
			return err
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: p.Cert.Subject.CommonName}}, key)
		if err != nil {
			return err
		}
		signed, err := identity.SignRequest(identity.ActionRenewPerson, identity.PersonRenewal{CSR: csr}, time.Now().Add(operatorRequestTTL), p.Key, p.Cert)
		if err != nil {
			return err
		}
		var issued identity.Issued
		if viaOrch {
			cl, err := o.dial(p)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout()
			defer cancel()
			if issued, err = cl.RenewPerson(ctx, signed); err != nil {
				return fmt.Errorf("orch: %w", err)
			}
		} else {
			body, err := signerCall(sg, http.MethodPost, "/v1/person-renew", signed)
			if err != nil {
				return err
			}
			if err := json.Unmarshal(body, &issued); err != nil {
				return fmt.Errorf("the signer's answer: %w", err)
			}
		}
		cert, err := x509.ParseCertificate(issued.Certificate)
		if err != nil {
			return fmt.Errorf("the signer's certificate: %w", err)
		}
		if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) || cert.Subject.CommonName != p.Cert.Subject.CommonName {
			return errors.New("the signer's certificate is not for the new key under the person's name")
		}
		enc, err := identity.EncryptPerson(pass, identity.Person{Key: key, Cert: cert})
		if err != nil {
			return err
		}
		if err := atomicfile.Write(*o.id, enc, 0o600); err != nil {
			return fmt.Errorf("the signer renewed the certificate, but %s was not replaced, and the new key stays in %s: run operator renew again: %w",
				*o.id, *o.id+pendingSuffix, err)
		}
		if err := os.Remove(*o.id + pendingSuffix); err != nil {
			_, _ = fmt.Fprintf(stderr, "naructl: warning: remove %s, which holds a key no longer needed: %v\n", *o.id+pendingSuffix, err)
		}
		role, _ := identity.RoleOf(cert)
		_, _ = fmt.Fprintf(stdout, "naructl: renewed %s for %s (%s), serial %s, valid until %s; the previous serial %s is revoked\n",
			*o.id, cert.Subject.CommonName, role, issued.Serial, issued.NotAfter.Format(time.RFC3339), identity.SerialOf(p.Cert))
		return nil
	}
}

// pendingKey returns the new key of a renewal of p: the one kept beside the file at path by a
// run for p's certificate whose answer was lost, or else a new one, kept there before it is asked
// for.
func pendingKey(path, pass string, p identity.Person) (*ecdsa.PrivateKey, error) {
	pending := path + pendingSuffix
	if data, err := os.ReadFile(pending); err == nil {
		kept, err := identity.DecryptPerson(pass, data)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", pending, err)
		}
		if key, ok := kept.Key.(*ecdsa.PrivateKey); ok && bytes.Equal(kept.Cert.Raw, p.Cert.Raw) {
			return key, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	// The kept file pairs the new key with the certificate it renews, so it names the renewal.
	enc, err := identity.EncryptPerson(pass, identity.Person{Key: key, Cert: p.Cert})
	if err != nil {
		return nil, err
	}
	if err := atomicfile.Write(pending, enc, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}
