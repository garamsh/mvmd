# Rotate a host's key pair

Replace the pair one host reports to orch with through the signer and the host API, and revoke the old serial once the host holds the new pair. It ends a leaked or retired pair; it does not rotate an authority's key. The design is [naru ADR 0077](../../architecture/naru/adr/0077-the-signer-rotates-a-hosts-pair-with-the-old-serial-revoked-registers-offline-pairs-by-serial-and-hostd-refuses-a-revoked-key.md).

`<admin>` is root's or an operator's encrypted person file, and each command takes `--socket`, or `--host-ca` and `--endpoint`, or `--config` and `--endpoint`, as the other signer commands do ([first-hosts.md](./first-hosts.md)). `--config <client file>`, an admin's Node API client file, is for a signer whose host's Node API serves a pair of another authority, which a `naructl` before `gen api-ca` was removed wrote: there `--host-ca` fails with `x509: certificate signed by unknown authority`. `rotate-host` also calls the host's API as `<admin>`, at `--host`, and checks the host's certificate against `--host-ca`, so it takes `--host-ca` with `--socket` or `--config` too. `TestFleet_RotatingARunningHostDeliversTheNewPairBeforeTheOldIsRevoked` and `TestFleet_RotatingAHostRevokesAnOfflinePairRegisteredBySerialAndTheHostServesTheNewPairAfterARestart` (`tooling/qemu/tests/rotate_fleet_test.go`) run steps 2 to 4, on hosts that take `<admin>` from the start.

## 0. Trust both host authorities

The pair a rotation delivers is issued by the signer's host authority. A host whose pair an earlier `naructl gen node` wrote offline serves a pair of another authority, the one `gen host-ca` wrote before naructl removed it. A deployment that rotates such a host through the signer gives the host's clients both authorities, or they refuse the new pair:

A signer initialised before `v0.1.0-rc.1` gives its authority the offline one's name, `CN=naru-host-ca`, with another key, so tell them apart by key and not by name.

1. Read the signer's host authority with `naructl signer ca` (`GET /v1/ca`) and keep the certificate under `# host authority` as `<signer host ca>`. The line gives the SHA-256 of its public key; `openssl x509 -in <authority file> -noout -pubkey | openssl pkey -pubin -outform der | sha256sum` prints that of any other certificate.
2. Orch: put it beside the offline authority in one PEM file and give that file to `gen node --orch-host-ca` (`spec.orch.hostCA`). Orch trusts every certificate of the file for the hosts' pairs. `gen node` accepts a file of several certificates.
3. The operator: put both in one PEM file, `<host authorities>`, and give it to the rotation's `--host-ca` and to every other client of the host API. A rotation given the signer's authority alone, for a host that still serves the offline one, stops with `x509: ECDSA verification failure` and leaves the old pair in use.
4. The hosts: they are clients of each other's host API when a Machine's volumes are copied. There is nothing to do on a host with `spec.host.orch` and `spec.host.revocationPublicKey`: it takes `<signer host ca>` for its peers from orch, at its agent's start and daily, once orch and the signer run this release ([naru ADR 0136](../../architecture/naru/adr/0136-a-host-takes-the-signers-host-authority-for-its-peers-when-the-revocation-key-signed-it-amending-adr-0122.md)). A host with `spec.host.orch` and no `spec.host.revocationPublicKey`, a signer host among them, takes the key through a patch that works on a running host: write `patch.yaml` with `spec: {host: {revocationPublicKey: <the revocation public key>}}` (the key the signer printed at its first start, which every `gen node --host-revocation-public-key` took) and apply it with `naructl apply -f patch.yaml --mode reboot <host flags>`, as `run-machines-across-hosts.md` §2 does. It changes no file the Node API reads, so it works where `signer/node/client-ca.crt` cannot be patched, and the host takes `<signer host ca>` at its next start. A host without `spec.host.orch`, a signer host or a seedless one, never enrolls, so orch lists no mesh address for it and no volume is copied to or from it: it needs nothing. Add `spec.host.orch` to it by the same patch only when it is to hold Machines.

Skip this for a host whose serving certificate the signer's host authority already issued (`openssl verify -CAfile <signer host ca> <the host's certificate>` prints `OK`), and give `--host-ca` the signer's host authority alone.

## 1. A host an earlier `gen node` wrote: let it take `<admin>`

`rotate-host` reaches the host as `<admin>`, whose certificate the signer's operator authority issued ([naru ADR 0128](../../architecture/naru/adr/0128-signer-rotate-host-reaches-the-host-as-admin-checks-that-it-presents-the-host-ids-certificate-and-a-host-an-earlier-gen-node-wrote-is-first-given-the-operator-authority-superseding-adr-0077-in-part.md)). hostd verifies its clients against `--client-ca`, `/run/naru-hostd/client-ca.crt`. On a host an earlier `gen node` wrote, that file holds the `gen host-ca` authority and orch's (`--host-client-ca`), not the operator authority, so the host refuses `<admin>`. `rotate-host` then stops before it revokes anything, with a message that names this step. Add the operator authority to the file first. A host that does not take the signer's host authority by itself (step 0) takes it in the same change:

1. From `naructl signer ca`, keep the certificate under `# operator authority` as `<operator ca>`, and `<signer host ca>` from step 0.
2. Read the file's current content with `naructl get config --config <the host's client file> --endpoint <host address>`. It is the `content` of the `spec.files` entry whose `path` is `/run/naru-hostd/client-ca.crt`.
3. Write `patch.yaml` with that entry, its content the current content followed by `<operator ca>` and `<signer host ca>`:

   ```yaml
   spec:
     files:
       - path: /run/naru-hostd/client-ca.crt
         content: |
           <the current content>
           <operator ca>
           <signer host ca>
   ```

4. Apply it with `naructl apply --config <the host's client file> --endpoint <host address> -f patch.yaml`. `spec.files` is merged by `path`, so the other files stay. hostd reads `--client-ca` again at the next handshake after it changes, so it needs no restart.

A host whose Node API you cannot reach takes the same change through its `user-data`: append `<operator ca>` and `<signer host ca>` to the content of that entry, give the host the new `user-data` the way it got the first, and reboot it. A changed `user-data` drops the revisions applied over the old one, so carry them into it.

Keep orch's authority in the file: orch reaches the host with it. Skip this step for a host that joined from the install seed or whose signer issues its pair: its `--client-ca` holds the operator authority already.

## 2. A pair an earlier `gen node` wrote: register its serial

A host whose certificate the signer issued is already known to it. A pair an earlier `gen node` wrote is issued offline from that authority, so the signer holds no record of it: register the certificate, from the user-data's `/run/naru-hostd/tls.crt` saved as `<tls.crt>`:

```
naructl signer register-host --admin <admin> --passphrase-file <passphrase file> --host-id <host ID> --cert <tls.crt>
```

It prints `naructl: registered serial <serial> for <host ID>; rotate-host revokes it`. The command refuses a certificate whose CN is not `--host-id`. A host the signer has no serial for is refused by the next step with a message that names this one.

The rotation replaces a registered serving pair too: the host serves the new pair at once, without a restart, and keeps it after one, though its seed still carries the old pair, because the host stores the pair beside `--host-key` (`serving.pem`) and serves that first.

## 3. Rotate

```
naructl signer rotate-host --admin <admin> --passphrase-file <passphrase file> --host-id <host ID> --host <host address> --host-ca <host authorities> --endpoint <control host>
```

For a control host whose Node API needs `--config` (above), add `--config <client file>`: `--host-ca` then checks the host alone.

`--host` is the host's address, an IP address with or without a port (`7443` when none is given). `--host-server-name` is the name the host's certificate is checked against in place of that address, which is `h-<id>` for a host that joined from the install seed ([first-hosts.md](./first-hosts.md)). The host must take `<admin>`'s certificate (step 1), and present a certificate that names `--host-id`, as its CN or a DNS name: a host that presents another's is refused before the new key is sent to it. The command does four things in this order:

1. The signer issues a new certificate for a key made on this workstation and revokes nothing.
2. The host takes the pair through `PUT /v1/identity`. It reports to orch with it first, and stores and serves it only when orch accepts.
3. naructl checks that the serial the host reports with is the new one, and waits up to 30 seconds until the host API presents the new certificate on a new connection.
4. The signer revokes every other serial it holds for the host. The list reaches the peers within its TTL (30 seconds) and the other signers at the next sync.

It prints `naructl: rotated <host ID>: it reports to orch with the new pair, serial <serial>, valid until <time>, and its old serials are revoked`. The key is written nowhere but the host.

If it fails before step 4, the old pair is valid and in use, and the message says so; the new serial is revoked by the next rotation. A host that refused `<admin>`'s certificate fails so, and the message names step 1 above. If it fails at step 4, the host already reports with the new pair and the message says to run the command again.

## 4. Check it, and what a revoked key does

Check it with `naructl host list`: the host keeps reporting to orch, its `LastSeen` advancing, and a client that presents the old pair is refused once the list has reached orch.

`naru-hostd` chooses its serving pair at start: the stored `serving.pem` when it is not revoked, else the seed pair (`/run/naru-hostd/tls.crt`) when that is not revoked, else it logs `refusing to serve with a revoked key` with the file, the subject and the serial, and exits 1. It checks the pair it serves and the one beside `--host-key` every minute and exits the same way. Only `naru-hostd` stops: init and the Node API keep running.

If the host's data disk is wiped, the stored pair is lost and the seed pair applies again. When that is revoked the host does not start: install it again from the install seed, so that it joins and the signer issues its pair (`naructl gen node` writes no pair for a host). Destroy the old key.
