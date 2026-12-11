# Renew or revoke a person

Renew the certificate of a person file (root's, an operator's, a reader's or an automation's) from the person's own device before it ends, and revoke a person by name when a file is lost or stolen. It does not cover a lost root person file, which the recovery key reissues (`naructl signer reissue-root`, [signer.md](../../architecture/naru/signer.md)). The design is [naru ADR 0124](../../architecture/naru/adr/0124-a-person-renews-its-certificate-for-a-new-key-in-its-last-90-days-the-renewal-revokes-the-old-one-a-person-is-revoked-by-name-and-a-persons-authority-files-trust-the-authority-by-its-key-superseding-adr-0121-in-part.md).

`<person file>` is the file `naructl operator person` wrote, and `<passphrase file>` the file of its passphrase. `<admin>` is root's or an operator's person file.

## 1. When a renewal is due

A person's certificate lives a year and renews in its last 90 days. From then on every naructl command that opens the file prints:

```
naructl: warning: the certificate of <person file> ends <time>; renew it with naructl operator renew --identity <person file>
```

A certificate that has ended renews nothing: root issues the person a new one (`naructl operator request`, `operator add`, `operator person`, [first-hosts.md](./first-hosts.md)).

## 2. Renew

Through orch:

```
naructl operator renew --identity <person file> --passphrase-file <passphrase file> --orch-url <orch URL> --orch-ca <orch authority>
```

or straight to the signer, with `--socket`, or `--host-ca <host authority file>` and `--endpoint`, in place of the two orch flags. The command:

1. makes a new key here and keeps it, encrypted under the same passphrase, in `<person file>.renewing`;
2. signs the renewal with the current file and sends it;
3. checks the certificate it gets is for the new key under the person's name;
4. replaces `<person file>` with the new key and certificate, mode 0600, under the same passphrase, and removes `<person file>.renewing`.

It prints `naructl: renewed <person file> for <name> (<role>), serial <serial>, valid until <time>; the previous serial <serial> is revoked`. The previous file's certificate is refused everywhere the revocation list reaches from then on, so copy the new file to every device that held the old one.

## 3. A renewal that failed

- **409, not due.** The certificate is not in its last 90 days. Nothing changed.
- **The answer was lost** (the command failed after sending). `<person file>` is unchanged and `<person file>.renewing` holds the key asked for. Run the same command again within 24 hours: it asks for the same key, and the signer answers it again. After 24 hours the previous certificate's revocation refuses it, and root issues a new certificate. Through orch that works only until orch has the list that revokes the previous certificate; after that, orch refuses the file, so run it with `--socket`, or `--host-ca` and `--endpoint`, on the signer, or have root issue a new certificate.
- **403 for another key.** The certificate was already renewed for a key this device does not hold: someone else holds a copy of the file and renewed it. Revoke the person by name (step 4) and have root issue a new certificate.

## 4. Revoke a person by name

```
naructl operator revoke --admin <admin> --passphrase-file <passphrase file> --name <name>
```

with `--socket`, or `--host-ca <host authority file>` and `--endpoint`. It prints `naructl: revoked every certificate of <name> issued until <time>`. It revokes every certificate of the name whose lineage began by then: the certificates root issued until then, and every renewal of them, by any signer and whenever it is issued, the renewals another signer issues before the list reaches it among them. The entry reaches the other signers, orch and the hosts with the list. A certificate root issues the person afterwards begins a lineage of its own and is valid. Only root revokes root by name.

Revoke a person by name, not by serial. `--serial` in place of `--name` revokes one certificate, and leaves a renewal issued from it valid. Within 24 hours of a renewal, `--serial` on the renewed certificate is undone by the next retry with the previous file, which the signer answers with another serial; it holds only once that window has passed.

## 5. A certificate renewed twice

orch's event log shows `person.renewed-twice` for a serial, with two key thumbprints, when two signers renewed one certificate for two keys: the person's file is in another hand. Revoke the person by name (step 4), and have root issue the person a new certificate. The signer that issued each renewal logged it with the person's name and the serial it renewed (`renewed a person's certificate`, `previous_serial`).
