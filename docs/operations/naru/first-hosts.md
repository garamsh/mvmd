# First hosts

The operator's steps from nothing to a control plane and the first hosts of a fleet, each host installed from one seed and admitted with its pairing code.

These are the steps for hosts that boot the naru-host image under init. A new cluster of package hosts, with no init, is bootstrapped as [new-cluster.md](../new-cluster.md) says ([ADR 0091](../../architecture/adr/0091-a-new-cluster-of-package-hosts-is-bootstrapped-from-one-cluster-file-each-member-runs-the-signer-orch-and-hostd-serving-its-own-signers-pair-and-root-reaches-the-signer-through-its-socket-forwarded-over-ssh.md)).

No fleet test runs these steps any more: the fleet tests on package hosts (`tooling/qemu/fleet`) configure the control hosts and the hosts as the install guide does ([install.md](../install.md)) and install no host from a seed (naru ADR 0142). Where the test and a real fleet differ, the step says so. Every command prints a line when it succeeds; the line each step shows is the one to look for before the next step.

Values in angle brackets are yours. `<dir>` is a directory on the workstation that is kept private: it holds root's key until step 3 and the person files after it. No authority key is ever on it: the signer makes and holds every authority.

## The control plane

### 1. Orch's recovery key

```
mvmctl orch init --out-dir <dir> --passphrase-file <passphrase file>
```

It prints `mvmctl: wrote <dir>/recovery.key (encrypted; keep it and its passphrase apart from the control host) and <dir>/recovery.pub (give it to mvm-orchd as --recovery-public-key)`.

### 2. The first control host's user-data

The first root identity is a key and a certificate request that `mvm-signer init` signs the first time the signer starts:

```
mvmctl operator request --name root --der --key-out <dir>/root.key --csr-out <dir>/root.csr
```

It prints `mvmctl: wrote the key <dir>/root.key (0600) and the certificate request <dir>/root.csr for root`. Then the user-data:

```
mvmctl gen node --name <name> --address <cidr> --mac <mac> --gateway <ip> --nameserver <ip> \
  --machine-prefix <cidr> --firecracker-sha256 <hex> \
  --extension naru-orch=<sha256 of naru-orch-ext-TAG.json> \
  --signer --signer-recovery-public <dir>/recovery.pub --signer-root-csr <dir>/root.csr \
  --signer-peer-listen <address>:<port> --signer-peer-name <address> \
  --out <dir>/<name>/naru.yaml --network-config <dir>/<name>/network-config
```

It prints `mvmctl: wrote <dir>/<name>/naru.yaml` and the network config's path. With `--signer`, the host's signer issues the host the certificate its Node API and host API serve, for its address and each `--serving-address`, and the APIs trust the signer's operator and orch authorities (`docs/architecture/signer.md`). `gen node` refuses an address that is not also a `--signer-peer-name` or an `--orch-san`, because init takes only names the configuration already gives the host.

Boot the host from the naru-host image with that user-data as its NoCloud drive. The signer's first start logs three PEM blocks on the console: the first root certificate, the revocation public key, and the host authority, which the host's certificate chains to. Copy all three from there; none is secret. Save the host authority as `<dir>/host-ca.pem`: it is the `--host-ca` of every command below that reaches a host's API.

### 3. The signer's root and orch's certificate

Join the root certificate to its key as the encrypted person file. Then have orch's key and certificate request made, and root sign the certificate through the Node API, which root reaches with its person file (`--host-ca` and `--endpoint`). The Node API forwards to the signer's socket and adds no authority:

```
mvmctl operator person --key <dir>/root.key --cert <dir>/root.crt --passphrase-file <passphrase file> --out <dir>/root.person
mvmctl orch csr --name orch-1 --dns orch-1 --ip <address> --key-out <dir>/orch-1.key --csr-out <dir>/orch-1.csr
mvmctl orch issue --admin <dir>/root.person --passphrase-file <passphrase file> --csr <dir>/orch-1.csr --name orch-1 \
  --host-ca <dir>/host-ca.pem --endpoint <address> --out <dir>/orch-1.crt
```

The lines to look for: `mvmctl: wrote <dir>/root.person for root (root, serial <serial>) and removed the plain key`, then `mvmctl: issued an orch certificate for orch-1, serial <serial>, valid until <time>; wrote <dir>/orch-1.crt`.

Orch's `spec.orch` needs the authority orch's certificate chains to, and the seed in step 6 needs the SHA-256 of its key. `mvmctl signer ca` and `mvmctl orch ca` print them, taken from the signer through the Node API as root:

```
mvmctl signer ca --identity <dir>/root.person --passphrase-file <passphrase file> --host-ca <dir>/host-ca.pem --endpoint <address>
mvmctl orch ca --identity <dir>/root.person --passphrase-file <passphrase file> --host-ca <dir>/host-ca.pem --endpoint <address>
```

`signer ca` prints the `orch`, `operator` and `host` authorities, and `orch ca` the orch authority alone, each as a line `# <name> authority, key SHA-256 <hex>` and the PEM. The hex is the SHA-256 of the authority's public key, which the authority's re-signing keeps, so a seed or a profile written with it outlives the certificate; a host whose seed or profile holds the SHA-256 of the authority's certificate is refused at its first connection to orch from `v0.1.0-rc.1`, so write it again with the key's. Save the orch authority's PEM as the orch authority file, which `--orch-ca` takes below. `spec.orch.ca` holds the orch and the operator authority's PEMs. The host authority, which issues the certificate a joined host sends with its heartbeat, may be there too but need not: orch reads it from its own signer's `GET /v1/ca` and verifies its API's callers against it when the revocation key signed it ([ADR 0097](../../architecture/adr/0097-orch-verifies-its-apis-callers-against-the-host-authority-its-own-signer-answers-when-the-revocation-key-signed-it-so-spec-orch-ca-need-not-hold-it.md)). Until orch has read it, which a signer that does not answer delays and orch's journal reports at warning level, a host whose authority `spec.orch.ca` lacks is answered 401 `a client certificate is required` and its LAST SEEN stays `never` ([#873](https://github.com/garamsh/mvmd/issues/873)). `TestAJoinedHostReportsWithTheSignersHostAuthorityWhenOrchsCALacksIt` (`orch/internal/orchd/host_authority_test.go`) checks both. Orch also writes the same file into the configuration of every host that joins from a seed, as that host's client trust, so it must hold the operator authority for step 9, where a joined host accepts an operator's certificate. The host authority there means a joined host trusts other hosts' certificates as clients, and a host's own certificate has no role on the host API, so it reaches nothing. Keep the host authority's PEM for one more use: orch verifies the hosts' API certificates against `spec.orch.hostCA`, which must hold it, since the signer issues every host's certificate from that authority, a control host's own among them. Orch serves no authority of its own, so `orch ca` reads it from the signer, as the signer's `GET /v1/ca` gives it.

Edit the first host's user-data to add orch (`spec.orch` and the file that carries its key, whose shapes are `lib/init/config`'s) and boot it again. Orch answers once its API does: `mvmctl host pending --orch-url https://<address>:7500 --orch-ca <orch authority file> --identity <dir>/root.person --passphrase-file <passphrase file>` prints the heading `HOST CODE ADDRESS FIRST SEEN HARDWARE` and no row. Every `mvmctl` command that talks to orch below takes those four flags, `--orch-url`, `--orch-ca`, `--identity` and `--passphrase-file`, which are left out for brevity.

### 4. The other two control hosts

Each is a `gen node` with `--signer --signer-replica` in place of `--signer-recovery-public` and `--signer-root-csr`. A replica signer logs its join key on the console; root authorises it, and the host's user-data takes the authorisation as `spec.signer.replica.join`:

```
mvmctl signer authorise-replica --admin <dir>/root.person --passphrase-file <passphrase file> \
  --host-id naru-<name> --join-key <file holding the join key> --out <dir>/authorisation-<name>
```

It prints `mvmctl: wrote root's authorisation for the signer of naru-<name> to <dir>/authorisation-<name>; it expires in <duration>`. Each replica's signer issues its own host the certificate its APIs serve, as the first one does, so root reaches each with `--host-ca <dir>/host-ca.pem` and that host's `--endpoint`.

## The fleet's inputs

### 5. The host profile

The profile holds what every host admitted from now on is built from: the Firecracker hash, the Machine pool, orch's address and authority hash, the registry the hosts pull images from, and the management network. A joined host's Node API trusts the authorities orch's callers chain to (the operator authority among them), so the operator's person file reaches it ([upgrade-a-host.md](./upgrade-a-host.md)). No authority of your own can be added: a profile with `apiClientCA` is refused ([naru ADR 0133](../../architecture/naru/adr/0133-the-person-made-client-authorities-are-refused-where-naru-does-not-write-them-and-a-joined-hosts-derived-client-ca-stays-superseding-adr-0125-in-part.md)).

```
mvmctl gen host-profile --firecracker-sha256 <hex> --machine-pool <cidr> \
  --orch-url https://<address>:7500 --orch-ca-sha256 <hex> --registry host=<host:port>,ca=<PEM file> \
  --host-management-prefix <cidr> --host-egress-interface <interface> --out <dir>/host-profile.json
mvmctl host profile set -f <dir>/host-profile.json
```

The lines to look for: `mvmctl: wrote <dir>/host-profile.json (mode 0644); load it with host profile set -f` (mode 0600 when the registry has a password), then `mvmctl: orch keeps the host profile; hosts admitted from now on are built from it`.

### 6. The seed

Each host takes its own enrollment key and its own seed, made the day it boots. A key lives at most 24 hours, enrolls only the first host that presents it, and is spent when that host is admitted (`docs/architecture/orch.md` §Enrollment). For each host `<name>`:

```
mvmctl enroll-key create --ttl 24h
mvmctl host install-seed --orch-url https://<address>:7500 --orch-ca-sha256 <hex> --enroll-key <file holding the secret> --out <dir>/seed-<name>.iso
```

`enroll-key create` prints `id`, `expires` and `secret` lines, and `The secret is shown once; orch keeps only its hash.`; save the secret to a file with mode 0600. `install-seed` is offline and prints `mvmctl: wrote <dir>/seed.iso; attach it to the host as a CD or a disk and boot the installer from the naru-host image`. The seed carries the key, so keep it as private as the key. `mvmctl enroll-key revoke <id>` prints `mvmctl: revoked enrollment key <id>` and ends the key: a host that boots from the seed afterwards is refused (`orch refused the enrollment` on its console) and does not appear in `host pending`. A second host booted from the same seed is refused the same way, and so is a host whose key has passed its 24 hours: make a new key and seed for it.

## Joining and admitting a host

### 7. Boot the host

On Proxmox, for each host:

1. Import the release's `naru-host-<version>.qcow2` as the host's boot disk.
2. Attach the host's own `seed-<name>.iso` as a CD-ROM drive.
3. Add a second, blank disk: it becomes the host's data disk. The host does not need a disk with files on it.
4. Give the host a DHCP reservation for its network interface's MAC address, the management address you want it to have, with a router, a DNS server and an NTP server. The host takes its address, router, DNS and time source from DHCP, so a real fleet needs a reservation per host. The fleet test serves one from the test process (`internal/dhcpserver`) that answers only the MACs it holds a reservation for, in the place of your DHCP server.
5. Start it.

The host enrolls and prints, on its console, `mvm-hostd: host h-<16 hex digits> waits for admission, pairing code <code>`. Each host makes its own key, so each shows its own ID and code.

`mvmctl host pending` lists them:

```
HOST CODE ADDRESS FIRST SEEN HARDWARE
h-<id> <code> <address> <time> 4 CPU, 3072 MiB, 1 disk(s), 1 link(s)
```

The hardware column is what the host reported: use it, with the address and the ID on the console, to tell which machine is which before admitting.

### 8. Admit the host

Match the code on the host's console to the row, then:

```
mvmctl host admit h-<id> --code <code from the console> --region <region> --label <key>=<value>
```

It prints `mvmctl: admitted host h-<id> in region <region>`. Orch has the signer issue the host's certificate, builds the host's configuration from the host profile and delivers it to the host, which applies it and reboots: its console shows `join configuration applied revision=1`, and `mvmctl host pending` no longer lists it. The host then reports to orch: `mvmctl host list` shows its region, labels, the Machine prefix orch allocated to it and a non-zero `LAST SEEN` (`GET /v1/hosts` carries the same, with `machinePrefix`), and a group whose `requiredLabels` match places a microVM on it.

Admit each host the same way. The admission spends the host's enrollment key, so a later boot from its seed enrolls nothing.

### 9. Read the host with an operator certificate

A joined host accepts the certificate `mvmctl operator add` issued, with the role of its unit: `root` and `operator` provision, `reader` and `automation` read. Run `mvmctl host --identity <dir>/<name>.person --passphrase-file <passphrase file> --host-ca <dir>/host-ca.pem --endpoint <address> --server-name <h-id>`, with the host authority of step 2. The same flags go on `mvmctl microvm`, `mvmctl snapshot` and the other host commands; a reader's write is refused with 403, and a client of another authority is refused by the handshake.

### The seed may be detached

Once a host is admitted and shows `join configuration applied`, it no longer needs the seed. From v0.1.0-dev.12 init, with no seed attached, finds the data disk by its default label `NARUDATA`, runs the configuration orch delivered and brings the network up as the last boot with the seed did. Detach the seed CD-ROM and restart the host to do it, and destroy the seed file and the key's secret. The admission spent the key, so neither enrolls a host again.

- A host on v0.1.0-dev.11 cannot boot without its seed. Its spent key stays in the seed; only from dev.12 may the seed also be detached.
- A host that was admitted on dev.11 must boot once on dev.12 with its seed attached before the seed is detached: init stores the seed's `network-config` at that boot. Detached before, it refuses with `no stored network-config; attach the seed for one boot`.
- With no seed and no stored configuration, or with a data disk labelled other than `NARUDATA`, init refuses and says so on the console. Attach the seed again, which wins as before.
