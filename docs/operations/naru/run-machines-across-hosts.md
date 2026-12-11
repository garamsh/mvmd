# Run Machines across hosts

The operator's steps to serve the Machine API to a caller, reach its Machines by name, move them between hosts and recover from a lost or reset host.

It starts from a control plane and at least two admitted hosts ([first-hosts.md](./first-hosts.md)). It does not cover the zone's DNS records, any path from the internet, or issuing the zone's wildcard certificate: those are the site's. The designs are [machines.md](../../architecture/naru/machines.md) and [proxy.md](../../architecture/naru/proxy.md). Of the steps below, `TestFleet_TwoProxyExposuresAreHeldByTwoProxyHostsAndBothByTheOneLeftWhenOneStops` (`tooling/qemu/tests/proxy_exposure_fleet_test.go`) runs the grant of step 2 and all of step 3's pool and exposures on two QEMU hosts whose user-data holds step 2's configuration from the start; it does not apply it as a patch.

Values in angle brackets are yours. Every `naructl` command that talks to orch takes `--orch-url`, `--orch-ca`, `--identity` and `--passphrase-file`, left out here. The signer commands take `--admin <admin> --passphrase-file <passphrase file>` and then `<signer flags>`: how they reach the signer through the Node API of its host.

A host's Node API is reached in one of two ways, by the certificate it serves:

- **A pair of the signer's host authority** (a host `gen node --signer` wrote, or one that joined from the install seed): `<signer flags>` are `--host-ca <host authority> --endpoint <address>`, and `<host flags>` are `--identity <person file> --passphrase-file <passphrase file> --host-ca <host authority> --endpoint <host address>`, with `--server-name <host ID>` for a joined host alone, whose certificate names its ID only.
- **A pair of another authority**, which a `naructl` before `gen api-ca` was removed wrote: the certificate names IP addresses and not the host ID, so the forms above fail with `x509: certificate signed by unknown authority`. `<signer flags>` are `--config <client file> --endpoint <address>` and `<host flags>` the same, the client file an admin's of that authority ([upgrade-a-host.md](./upgrade-a-host.md)). Rotating the host's pair ([rotate-a-host.md](./rotate-a-host.md)) does not change this: the first form went on failing on the two hosts rotated on aurora ([#389](https://github.com/garamsh/naru/issues/389#issuecomment-7433328920)).

## 1. What the fleet needs

- **The Machine API.** Every orch member runs with the same `spec.orch.machineZone` (`naructl gen node --orch-machine-zone <zone>`), the zone of the stable names. A member serves the API on port 7600, or on `--orch-machine-api-listen`. Where the host's signer already listens on 7600 (`spec.signer.peerListen`), give another port, such as `0.0.0.0:7700`, and use it in step 5's URL. The member presents orch's certificate, so that certificate names the address callers dial (`naructl orch csr --dns` or `--ip`).
- **Capacity and egress.** The host profile has `--machine-pool`, `--host-management-prefix` and `--host-egress-interface` (first-hosts.md step 5): a Machine leaves its host by that interface, under its own `networkPolicy`. The profile's registry holds the images the Machines run.
- **A stored profile from before commit `5f1e5e94df055ee984c087e1998533e6037c98dc`** holds a `guest` field orch no longer reads. Orch reads the stored profile without it, so there is nothing to rewrite for it ([naru ADR 0140](../../architecture/naru/adr/0140-a-stored-host-profile-with-the-retired-guest-field-is-read-without-it-and-a-write-with-it-stays-refused-amending-adr-0106.md)). A profile file that still has `guest` is refused by `naructl host profile set`: remove the field from the file first.
- **The mesh.** The profile has `--mesh-pool <cidr>`, apart from the Machine pool, every network and every address pool ([naru ADR 0113](../../architecture/naru/adr/0113-hosts-form-a-wireguard-mesh-with-an-address-each-hosts-that-cannot-be-reached-dial-out-to-relays-and-orch-rotates-every-hosts-key-amending-adr-0045-item-5-adr-0048-item-5-and-adr-0049-item-6.md)). A proxy reaches a Machine on another host from its host's mesh address. Hosts admitted earlier get an address on orch's next pass; `naructl host get <host ID>` shows a host's `meshAddress`.

## 2. The proxy hosts

A site runs at least two. A proxy host both runs `naru-proxy` and holds the operator's grant ([naru ADR 0119](../../architecture/naru/adr/0119-the-proxy-role-is-the-operators-grant-and-orch-tells-every-host-the-proxy-peers-and-the-mesh-pool-with-its-peers-superseding-adr-0112-items-5-6-and-7-in-part.md)). The grant gives the host every alias's private key, so give it only to hosts you trust with them.

1. Write `patch.yaml`. `certificate` is the zone's wildcard certificate (`*.<zone>`) followed by the intermediate certificates between it and a root the callers trust (the root itself is not needed), and the file is its key. `lanInterface` is the interface the host announces exposed LAN addresses on; the host holds none without it, and it needs `spec.host.network.managementPrefix` (`docs/architecture/config.md`).

   ```yaml
   spec:
     host:
       network:
         lanInterface: <interface>
     proxy:
       certificate: |
         <the certificate and its chain, PEM>
     files:
       - path: /run/naru-proxy/zone.key
         mode: "0600"
         owner: {uid: 6003, gid: 6003}
         content: |
           <the key, PEM>
   ```

   `patch.yaml` holds the zone's key: keep it private and delete it after the apply. The proxy listens on `0.0.0.0:443` unless `spec.proxy.listen` says otherwise (`docs/architecture/config.md`).
2. Apply it and reboot: `naructl apply -f patch.yaml --mode reboot <host flags>`, with the `<host flags>` of the host's kind, above.
3. Grant the role: `naructl host grant-proxy <host ID>` prints `naructl: host <host ID> holds the proxy role`. `naructl host revoke-proxy <host ID>` takes it back.

## 3. The names' way in from the LAN

Each proxy exposure is one LAN address on which a proxy host takes 443, and 80 to redirect to HTTPS. With one exposure for each proxy host, each holds one address, and the host left takes both when one stops ([naru ADR 0117](../../architecture/naru/adr/0117-proxy-exposures-are-spread-over-the-proxy-hosts-one-address-to-a-host-while-there-are-hosts-enough-superseding-adr-0112-item-8s-several-addresses-in-part.md)).

A pool that exists already serves too (`naructl address-pool list`): skip to 3. An address another exposure holds is refused with 409 `address <address> is held` (`code` `address-held`); one another host on the LAN holds is applied and then listed as `pending (address-taken)`. Check `naructl exposure list` and `naructl proxy-exposure list` first; one still being released holds its address until it is gone.

1. A pool must list at least one network, although a proxy exposure draws from any pool. If you have none, write `network.yaml` and apply it with `naructl network apply -f network.yaml`:

   ```yaml
   name: <network>
   prefix: <a private prefix nothing else uses>
   ```

2. Write `pool.yaml` with LAN addresses nothing else uses, and apply it with `naructl address-pool apply -f pool.yaml`. It prints `naructl: address pool <pool> applied: <cidrs> for <networks>`.

   ```yaml
   name: <pool>
   cidrs: [<cidr>]
   networks: [<network>]
   ```

3. For each exposure write `exposure.yaml` and apply it with `naructl proxy-exposure apply -f exposure.yaml`. Without `requestedAddress`, orch picks one.

   ```yaml
   id: <exposure ID>
   pool: <pool>
   requestedAddress: <address>
   ports: [443, 80]
   ```

4. `naructl proxy-exposure list` shows each with its address and holding host, in the phase `announced`. `naructl proxy-exposure get <exposure ID>` shows one, and `naructl proxy-exposure delete <exposure ID>` releases it.
5. In your DNS, point `*.<zone>` at the exposures' addresses.

## 4. The caller

A caller is a use's provider, which reaches only its own Machines. It makes its own key where it runs and registers with a one-time token ([naru ADR 0116](../../architecture/naru/adr/0116-a-caller-registers-once-with-a-one-time-token-root-asks-the-signer-for-and-a-key-it-makes-where-it-runs-and-renews-its-own-certificate-superseding-adr-0108-item-4s-issuance.md)).

For a provider, root writes a token and hands it over privately:

```
naructl caller token --name <caller> --ttl 1h --admin <admin> --passphrase-file <passphrase file> <signer flags> --out <token file>
```

It prints `naructl: wrote a registration token for the caller <caller> to <token file> (0600); it is taken once, until <time>`.

For a test or a recovery, root issues the certificate and key directly, for at most 90 days:

```
naructl caller credential --name <caller> --days <days> --admin <admin> --passphrase-file <passphrase file> <signer flags> \
  --cert-out <caller cert> --key-out <caller key>
```

It prints `naructl: issued a caller certificate for <caller>, serial <serial>, valid until <time>; wrote <caller cert> and the key <caller key> (0600)`.

If the caller publishes names of its own, root or an operator grants it the domains they end in. A domain is outside the zone and has two labels or more:

```
naructl caller grant --name <caller> --alias-domain <domain>
```

It prints `naructl: the caller <caller> may publish aliases in <domain>`. Repeat `--alias-domain` for several: the command replaces the whole grant. `naructl caller grant --name <caller> --no-alias-domains` withdraws every domain; aliases already published stay.

`naructl caller revoke --name <caller> --admin <admin> --passphrase-file <passphrase file> <signer flags>` revokes every certificate of the caller.

## 5. Machines

No `naructl` command creates a Machine: the caller does, over the Machine API ([naru ADR 0108](../../architecture/naru/adr/0108-orch-serves-a-versioned-machine-api-that-names-machines-and-never-hosts-to-callers-holding-a-signer-issued-caller-certificate.md)), with its Go client `lib/machineapi` or any HTTPS client that presents its certificate and trusts the orch authority. To try it with the pair of step 4, first publish an image in the profile's registry that meets both of these:

- Its manifest is an OCI image manifest or index, or a Docker v2 schema 2 manifest or manifest list, which `docker push` can write ([ADR 0078](../../architecture/adr/0078-a-pull-reads-a-docker-v2-schema-2-manifest-or-manifest-list-as-its-oci-equivalent-and-refuses-schema-1.md)). A Docker schema 1 manifest is refused with `not an OCI or Docker v2 image manifest or index`.
- Its entrypoint can listen on its service's port as the image's user. In the guest a non-root user cannot bind a port below 1024: the entrypoint exits and `naructl events` shows `machine.restart`.

The second was seen on aurora at commit `aba2efc5049797e10f61390c5eb3bdc038d3ac37` ([#389](https://github.com/garamsh/naru/issues/389#issuecomment-7433139754)), as was the refusal of a Docker v2 manifest, which ADR 0078 since removed. Then write `machine.json`:

```json
{
  "image": "<repository>@sha256:<digest>",
  "cpu": 1,
  "memoryBytes": 536870912,
  "rootDiskBytes": 2147483648,
  "volumes": [{"name": "data", "sizeBytes": 1073741824, "mountPath": "/data"}],
  "services": [{"name": "web", "port": 8080, "protocol": "http"}],
  "shape": {"region": "<region>"},
  "state": "running"
}
```

```
curl --cacert <orch authority file> --cert <caller cert> --key <caller key> -X PUT \
  -H 'Content-Type: application/json' --data-binary @machine.json \
  https://<orch address>:<Machine API port>/machines/v1alpha1/machines/<machine>
```

It answers 201 for a new Machine and 200 for the same specification again. A `GET` of the same URL shows `status.phase` and, in `status.address.name`, the stable name. Orch places the Machine ([naru ADR 0110](../../architecture/naru/adr/0110-orch-places-a-machine-on-the-host-that-fits-its-shape-by-capacity-orch-accounts-for-itself-and-labels-and-spreads-machines-across-hosts-amending-adr-0042s-placement.md)); a `DELETE` removes it with its volumes.

The operator reads every caller's Machines: `naructl machine list` shows `CALLER NAME PHASE HOST EPOCH MOVE`, and `naructl machine get <caller>/<machine>` one as JSON. For a Machine that stays `pending`, `machine get` shows the reason, such as the free memory no host has.

**Names** ([naru ADR 0112](../../architecture/naru/adr/0112-a-machine-is-reached-by-a-stable-name-through-naru-proxy-which-terminates-tls-reads-the-routes-orch-pushes-to-its-host-and-forwards-over-the-mesh-amending-adr-0085-items-3-5-and-6.md), [naru ADR 0120](../../architecture/naru/adr/0120-a-machines-stable-name-is-one-m-label-under-the-shared-garam-run-zone-and-naru-takes-no-alias-in-the-zone-superseding-adr-0112-items-1-and-3-in-part.md)). The first service is `m-<id>.<zone>` and each other one `m-<service>--<id>.<zone>`. Only a Machine with a service is reached. Check it from the LAN with `https://m-<id>.<zone>/`.

**Aliases.** The caller publishes a name in a granted domain with `PUT /machines/v1alpha1/aliases/<hostname>` and a body of `machine`, `service`, and the hostname's `certificate` and `key`. Its DNS points at the exposures' addresses too. A domain not granted is 403 `alias-domain-not-granted`, a name in the zone 422, and an alias goes with its Machine.

## 6. Move a Machine, or drain a host

A Machine moves only when asked ([naru ADR 0109](../../architecture/naru/adr/0109-each-host-is-authoritative-for-what-runs-on-it-and-keeps-running-it-without-orch-orch-keeps-desired-state-placement-and-routes-and-a-machine-is-rebound-only-on-its-old-hosts-acknowledgement-or-abandonment.md)). It is stopped while its volumes are copied to the target; its name does not change, and its root disk is made again from the image.

The copy runs host to host: the target fetches from the source, and each checks the other's certificate. The source's must name its host ID, and each authority must be in the other's client authorities. A host whose pair an earlier `naructl gen node` wrote offline meets neither as it is, so first take every such host through [rotate-a-host.md](./rotate-a-host.md) steps 0 to 3. Otherwise the move stays at `stopped` and orch logs, at each retry, `the peer's certificate names none of [<source host ID>]` or `x509: certificate signed by unknown authority`; end it with `--cancel`.

```
naructl machine move <caller>/<machine>
```

It prints `naructl: Machine <caller>/<machine> moves from <host ID>, <step>`. `--region <region>` and `--label <key>=<value>` narrow the target. `naructl machine list` shows the step and `<source>-><target>` in `MOVE` until the move ends, and `naructl events` shows `machine.moved` or `machine.move-aborted`. Before the move commits, `naructl machine move <caller>/<machine> --cancel` ends it and the source starts again. A source that does not answer holds the move.

To empty a host for maintenance:

1. `naructl host drain <host ID>` prints `naructl: host <host ID> is draining`. Nothing new is placed on it, and orch moves its Machines, one at a time from a host and two in the fleet.
2. Wait until `naructl machine list` shows none on it. A Machine that fits nowhere else stays, with the event `machine.drain-held`: free capacity or add a host.
3. After the maintenance, `naructl host undrain <host ID>` prints `naructl: host <host ID> is not draining`. Nothing moves back by itself.

## 7. A lost host

A host that stops answering keeps its Machines `unknown`: they are not made elsewhere, and a host cut off from orch but alive keeps running them. Orch cannot tell the two apart, so you decide.

1. If the host can come back with its disks, bring it back and stop here.
2. Otherwise fence it outside naru first: power it off through its hypervisor or BMC, or confirm it is off. Abandoning a host that still runs makes two copies of a Machine possible.
3. `naructl host abandon <host ID> --fenced "<how you fenced it>"` prints `naructl: host <host ID> is abandoned; its certificates are revoked (<serials>)`. If it says the revocation is pending, run it again. Its Machines become `lost`.
4. For each `lost` Machine, either its caller deletes it, or you give it new, empty volumes on another host: `naructl machine move <caller>/<machine> --abandon-volumes`. The data on the old volumes is not brought along.
5. `naructl machine abandoned-volumes list` shows what stays on the abandoned host. `naructl machine abandoned-volumes delete <caller>/<machine> --host <host ID> --epoch <epoch>` deletes an entry's volumes once nobody wants them.
6. Never power the fenced host on as it was: it would start every Machine it ran again. Bring it back only through a reset of scope `data` or `all` from maintenance mode, or a reinstall. Once no Machine is bound to it, `naructl host remove <host ID>` forgets it, and a reinstalled machine joins as a new host (first-hosts.md steps 7 and 8).

## 8. Reset a host, and restore a signer host

Drain the host first (step 6), so that its Machines are on other hosts.

- **A host that is reset** follows [recover-a-member-or-host.md](./recover-a-member-or-host.md) part 3, with `naructl reset --scope <scope> --confirm <host ID>`. A reset of scope `data` removes the Machines' disks and keeps the host's identity, its system extensions and its stored configuration ([naru ADR 0129](../../architecture/naru/adr/0129-a-reset-of-scope-data-keeps-the-hosts-identity-the-system-extensions-and-the-stored-configuration-and-a-signer-host-is-reset-only-of-its-data-with-a-restore-for-it-superseding-adr-0082-in-part.md)).
- **A signer host** is reset of scope `data` only, and only while `spec.signer.restore` holds root's unexpired request for it, with which its signer restores itself at the next boot ([naru ADR 0127](../../architecture/naru/adr/0127-a-blank-signer-restores-itself-at-its-start-from-spec-signer-restore-for-roots-offline-request-bound-to-the-bundle-the-host-and-a-day-superseding-adr-0040-in-part.md), [recover-the-control-plane.md](./recover-the-control-plane.md) steps 1 to 3). The reset removes orch's data with the disk.
- **A host's key pair** that leaked is rotated as `--admin` without a reset ([rotate-a-host.md](./rotate-a-host.md), [naru ADR 0128](../../architecture/naru/adr/0128-signer-rotate-host-reaches-the-host-as-admin-checks-that-it-presents-the-host-ids-certificate-and-a-host-an-earlier-gen-node-wrote-is-first-given-the-operator-authority-superseding-adr-0077-in-part.md)).
