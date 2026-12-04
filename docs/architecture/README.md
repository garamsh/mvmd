# Architecture

Current architecture of the system and the decisions behind it. This file is the index; workers read it before touching code, the PM keeps it honest.

## Structure

- **Responsibility documents** (one `.md` per domain or concern, e.g. `memory.md`, `gateway.md`) — the single source of truth for how the system is shaped *now*. To know the current state, read only these.
- **`adr/`** — the record of individual decisions: direction taken, context, rejected alternatives.

## Rules

1. **Responsibility document skeleton**: current decisions (consolidated) / rationale summary with links to the relevant ADRs / open questions. Do not copy ADR content — synthesize the present state.
2. **ADRs are append-only.** Once merged, the body is frozen. Exceptions: updating the status field (`accepted` → `superseded by ADR-XXXX`), fixing typos or broken links, and appending a dated entry under `## Errata` when the decision stands but a fact supporting it was wrong — the erratum names what falsified it, and the original text stays intact. A changed decision means a new ADR that supersedes the old one — never an edit. An ADR number is never reused or renumbered. An ADR whose subject was removed is not deleted: its status changes, under the status-field exception above, to `retired by PR #N: <reason>`, naming the pull request that removed the subject and why. A deleted or renumbered ADR breaks every citation of it, in this repository and in others.
3. **Decisions land in pairs.** A PR that adds or supersedes an ADR must update the affected responsibility documents in the same PR. A PR with only one of the two is rejected — the final state must always live in the responsibility documents.
4. Keep this index current: every responsibility document and every ADR is listed here. An ADR covers a decision that changes a project rule — a settled choice that does not affect the rules does not earn one. A retired ADR stays listed, marked retired. A project that already deleted ADRs restores nothing: it lists each deleted number as removed, with the reason, so the number stays visibly taken.
5. **Every domain or concern has a responsibility document.** The PR that introduces one adds its document; the PR that removes one deletes it. A system with no code yet has no more than `structure.md` (rule 6), and that is the correct state.
6. **Structural rules live in `structure.md`.** The shape chosen at bootstrap imposes rules — what the unit is, what may reference what, when a new one is earned — and they belong in the responsibility document for that concern, where a reviewer cites one by line and a correction is an ordinary edit. Not the ADR: rule 2 freezes that body, so superseding the choice of shape would be the price of fixing a rule's wording.
7. **A point the structural rules leave to the project is settled in an ADR** — the one recording the shape where the question is met at bootstrap, a later one where it is met later. Which side is taken decides what counts as a defect, so it is a decision under rule 4, and the ADR still holds the record after bootstrap. Nothing obliges a project to settle a question it has not met: until then the point waits under `structure.md`'s open questions, where it binds nothing, and moves into that document's current decisions when the project takes a side.
8. **Structural rules yield only to what a framework imposes.** Where `structure.md` and a convention file decide the same case differently, `structure.md` governs, unless the stack-specific file that applies decides it as its framework imposes it — the alternative fails to build or run, so the project cannot restate it. A stack file's spelling of a structural rule is not that: the rule it spells is `structure.md`'s. The shape chosen at bootstrap is this project's own refinement of what a stack-neutral file states for every project. A project with no `structure.md` meets no such conflict, and this rule asks nothing of it.

## Index

Responsibility documents:

- [structure.md](./structure.md) — the hexagonal shape, repository layout, boundaries and dependency direction, ports
- [runtime.md](./runtime.md) — what mvmd owns on a node, its boundary with gaon, fencing, the node network, VMM confinement, registry access, invariants
- [runtime-api.md](./runtime-api.md) — the runtime API: operations, calling rules, version v1alpha2, fencing deadline
- [driver.md](./driver.md) — the VMM Driver contract
- [image.md](./image.md) — image pull and conversion, MachineImage, node image cache, integrity
- [guest.md](./guest.md) — the Guest Agent, guest boot order, guest kernel scope

The steps an operator runs to install, upgrade and recover mvmd are in [../operations/README.md](../operations/README.md); they follow these documents and decide nothing in them.

Decisions:

- [ADR 0001](./adr/0001-mvmd-is-a-containerd-like-microvm-runtime-that-does-not-know-gaon.md) — mvmd is a containerd-like microVM runtime that does not know gaon
- [ADR 0002](./adr/0002-mvmd-is-structured-as-a-hexagonal-application.md) — mvmd is structured as a hexagonal application
- [ADR 0003](./adr/0003-a-per-machine-supervisor-enforces-the-fencing-expiry.md) — a per-Machine supervisor enforces the fencing expiry
- [ADR 0004](./adr/0004-the-runtime-api-is-grpc-on-a-unix-socket-with-committed-generated-code.md) — the runtime API is gRPC on a Unix socket, with committed generated code
- [ADR 0005](./adr/0005-untrusted-images-are-converted-in-a-converter-microvm.md) — untrusted images are converted in a converter microVM
- [ADR 0006](./adr/0006-mkfs-erofs-converts-an-image-one-layer-at-a-time.md) — mkfs.erofs converts an image one layer at a time
- [ADR 0007](./adr/0007-the-node-image-cache-is-an-oci-image-layout-published-by-one-index-swap.md) — the node image cache is an OCI image layout, published by one index swap
- [ADR 0008](./adr/0008-fs-verity-on-the-host-guards-every-read-of-a-machineimage.md) — fs-verity on the host guards every read of a MachineImage
- [ADR 0009](./adr/0009-a-machines-root-disk-is-a-sparse-raw-file-with-one-holder.md) — a Machine's root disk is a sparse raw file with one holder (the location of the root disk is amended by ADR 0021)
- [ADR 0010](./adr/0010-a-machine-boots-a-pinned-kernel-and-the-guest-agent-initrd-from-raw-block-devices.md) — a Machine boots a pinned kernel and the Guest Agent initrd from raw block devices (the pin is extended to the initrd by ADR 0030)
- [ADR 0011](./adr/0011-each-machine-gets-a-routed-tap-and-addresses-mvmd-assigns.md) — each Machine gets a routed tap and addresses mvmd assigns (the tap's accepted sources are amended by ADR 0061, and its choice of a Machine's address by ADR 0069)
- [ADR 0012](./adr/0012-nftables-on-the-host-enforces-each-machines-policy-at-its-tap.md) — nftables on the host enforces each Machine's policy at its tap (the tap's accepted sources are amended by ADR 0061)
- [ADR 0013](./adr/0013-a-network-policy-is-an-allow-list-of-address-protocol-and-port-rules.md) — a network policy is an allow-list of address, protocol and port rules
- [ADR 0014](./adr/0014-the-guest-agent-serves-a-grpc-contract-it-owns-over-vsock.md) — the Guest Agent serves a gRPC contract it owns over vsock
- [ADR 0015](./adr/0015-the-supervisor-confines-every-vmm-process-the-same-way.md) — the supervisor confines every VMM process the same way (the names of the files in the VMM's mount namespace are amended by ADR 0019)
- [ADR 0016](./adr/0016-a-restored-guest-reseeds-from-host-entropy-and-takes-its-time-from-the-host.md) — a restored guest reseeds from host entropy and takes its time from the host (the clock is also set at a boot, by ADR 0044)
- [ADR 0017](./adr/0017-the-converter-serves-a-grpc-contract-it-owns-and-carries-mkfs-erofs-in-its-initrd.md) — the converter serves a gRPC contract it owns and carries mkfs.erofs in its initrd
- [ADR 0018](./adr/0018-a-graceful-stop-goes-through-the-guest-agent-and-the-vmm-request-is-the-fallback.md) — a graceful stop goes through the Guest Agent, and the VMM request is the fallback
- [ADR 0019](./adr/0019-a-vmm-sees-its-machines-files-at-fixed-paths-in-its-root.md) — a VMM sees its Machine's files at fixed paths in its root, and the supervisor presents the file it checked
- [ADR 0020](./adr/0020-the-supervisor-serves-the-vmms-serial-console-on-a-socket-outside-its-root.md) — the supervisor serves the VMM's serial console on a socket outside its root (the choice of pipes for the VMM's standard input and output is superseded by ADR 0025)
- [ADR 0021](./adr/0021-a-root-disk-is-a-file-in-the-disks-directory-of-mvmds-state-directory.md) — a root disk is a file in the disks directory of mvmd's state directory
- [ADR 0022](./adr/0022-the-guest-finds-a-hot-plugged-disk-by-rescan-and-releases-it-before-the-unplug.md) — the guest finds a hot-plugged disk by rescan and releases it before the unplug (the rule for which device `FindDisk` takes is superseded by ADR 0028)
- [ADR 0023](./adr/0023-a-restart-settles-a-running-machines-disks-against-the-vmms-drives.md) — a restart settles a Running Machine's disks against the VMM's drives
- [ADR 0024](./adr/0024-the-converters-user-holds-the-output-file-only-while-its-vmm-runs.md) — the converter's user holds the output file only while its VMM runs (adds to the steps 6 and 7 of ADR 0007's Pull image)
- [ADR 0025](./adr/0025-the-supervisor-gives-the-vmm-a-raw-mode-pseudo-terminal-as-its-console.md) — the supervisor gives the VMM a raw-mode pseudo-terminal as its console (supersedes ADR 0020's pipes)
- [ADR 0026](./adr/0026-the-supervisor-ends-a-vmm-whose-event-pipe-reports-a-guest-reset.md) — the supervisor ends a VMM whose event pipe reports a guest reset (extends what ADR 0015's description carries)
- [ADR 0027](./adr/0027-a-restored-vmms-root-holds-the-boot-files-its-vmm-opens-on-restore.md) — a restored VMM's root holds the boot files its VMM opens on restore (replaces driver.md's rule that a restored root holds no kernel and no initrd; the initrd it binds carries its digest since ADR 0030)
- [ADR 0028](./adr/0028-find-disk-takes-the-one-virtio-block-device-the-agent-has-not-accounted-for.md) — `FindDisk` takes the one virtio block device the agent has not accounted for (supersedes ADR 0022's rule for which device `FindDisk` takes)
- [ADR 0029](./adr/0029-a-machine-has-a-resource-ceiling-chosen-at-create-which-bounds-a-live-resize-and-the-vmms-limits.md) — a Machine has a resource ceiling chosen at create, which bounds a live resize and the VMM's limits
- [ADR 0030](./adr/0030-the-guest-agent-and-converter-initrds-are-pinned-by-digest-as-the-kernel-is.md) — the Guest Agent and converter initrds are pinned by digest, as the kernel is (extends ADR 0010's pin from the kernel to the initrd, and ADR 0027's restore binding)
- [ADR 0031](./adr/0031-the-snapshot-store-publishes-a-snapshots-state-files-owned-by-mvmd-and-read-only.md) — the Snapshot Store publishes a snapshot's state files owned by mvmd and read-only
- [ADR 0032](./adr/0032-the-guest-agent-ends-the-machine-by-the-method-the-kernel-command-line-names.md) — the Guest Agent ends the Machine by the method the kernel command line names
- [ADR 0033](./adr/0033-a-vmm-that-ends-on-its-own-moves-its-machine-to-stopped-with-the-reason.md) — a VMM that ends on its own moves its Machine to Stopped with the reason (the daemon finds it through the supervisors it lists; "Restart policy is not mvmd's" is amended by ADR 0062)
- [ADR 0034](./adr/0034-the-node-reclaims-nothing-by-its-own-policy-and-the-runtime-api-lists-and-removes-what-it-holds.md) — the node reclaims nothing by its own policy, and the runtime API lists and removes the snapshots and images it holds
- [ADR 0035](./adr/0035-the-runtime-api-streams-listings-and-searches-and-serves-one-alpha-version-at-a-time.md) — the runtime API streams listings and searches and serves one alpha version at a time (`v1alpha2`)
- [ADR 0036](./adr/0036-the-runtime-api-creates-lists-and-deletes-a-node-local-disk-through-the-disk-adapter.md) — the runtime API creates, lists and deletes a node-local disk through the Disk adapter
- [ADR 0037](./adr/0037-a-restores-guest-catch-up-is-bounded-by-the-boot-timeout-as-a-starts-boot-is.md) — a restore's guest catch-up is bounded by the boot timeout, as a start's guest boot is
- [ADR 0038](./adr/0038-a-disk-file-belongs-to-the-machine-that-holds-it.md) — a disk file belongs to the Machine that holds it (completes what ADR 0036 left open about a VMM opening a Create disk disk)
- [ADR 0039](./adr/0039-runtime-info-reports-the-nodes-capacity-and-mvmd-admits-no-call-by-it.md) — runtime info reports the node's capacity, and mvmd admits no call by it
- [ADR 0040](./adr/0040-a-driver-states-the-most-of-a-machine-it-accepts-and-the-inside-refuses-a-request-above-it.md) — a Driver states the most of a Machine it accepts, and the inside refuses a request above it
- [ADR 0041](./adr/0041-a-snapshot-records-its-disks-a-restore-takes-exactly-those-and-a-non-root-disk-reaches-the-guest-by-hot-plug.md) — a snapshot records its disks, a restore takes exactly those, and a non-root disk reaches the guest by hot-plug (decision 3 superseded by ADR 0042)
- [ADR 0042](./adr/0042-the-supervisor-links-the-files-a-process-description-lists-into-the-run-directory-before-the-vmm-starts.md) — the supervisor links the files a process description lists into the run directory before the VMM starts
- [ADR 0043](./adr/0043-an-exited-command-carries-the-time-the-guest-agent-reaped-it-by-the-guests-clock.md) — an exited command carries the time the Guest Agent reaped it, by the guest's clock
- [ADR 0044](./adr/0044-boot-sets-the-guests-wall-clock-to-the-hosts-as-catchup-does.md) — Boot sets the guest's wall clock to the host's, as CatchUp does (it amends the scope of ADR 0016's clock from a restore to a boot and a restore)
- [ADR 0045](./adr/0045-a-node-offers-named-kernels-a-machine-records-the-name-it-is-created-with-and-a-restore-matches-the-recorded-digest.md) — a node offers named kernels, a Machine records the name it is created with, and a restore matches the recorded digest (it replaces ADR 0010's one kernel per node with a named set)
- [ADR 0046](./adr/0046-a-bound-the-node-is-configured-with-is-reported-and-refused-as-precondition-failed-while-measured-capacity-stays-the-clients.md) — a bound the node is configured with is reported and refused as precondition failed, while measured capacity stays the client's (it extends ADR 0039)
- [ADR 0047](./adr/0047-a-pull-reads-the-registry-credentials-and-ca-at-each-lookup-and-takes-a-credential-from-a-helper.md) — a pull reads the registry credentials and CA at each lookup, and takes a credential from a helper
- [ADR 0048](./adr/0048-the-guest-agent-runs-the-entrypoint-as-a-named-user-and-places-files-from-the-boot-call-in-a-tmpfs-it-alone-mounts.md) — the guest agent runs the entrypoint as a named user and places files from the Boot call in a tmpfs it alone mounts
- [ADR 0049](./adr/0049-traffic-to-a-configured-no-masquerade-prefix-keeps-the-machines-source-address-and-runtime-info-reports-the-machine-prefixes.md) — traffic to a configured no-masquerade prefix keeps the Machine's source address, and runtime info reports the Machine prefixes (it adds an exception to the masquerade of ADR 0011)
- [ADR 0050](./adr/0050-the-guest-agent-mounts-an-attached-disks-ext4-at-a-path-and-grows-it-online.md) — the guest agent mounts an attached disk's ext4 at a path and grows it online
- [ADR 0051](./adr/0051-create-machine-takes-a-command-args-env-user-and-files-which-the-machine-keeps-and-sends-at-every-boot.md) — Create Machine takes a command, args, env, user and files, which the Machine keeps and sends at every boot
- [ADR 0052](./adr/0052-a-machine-keeps-a-working-directory-and-a-start-from-created-or-stopped-may-replace-its-env-and-files.md) — a Machine keeps a working directory, and a start from Created or Stopped may replace its env and files (it supersedes ADR 0051 on a change of env and files)
- [ADR 0053](./adr/0053-create-disk-takes-a-filesystem-and-an-attachment-takes-a-mount-path-the-guest-agent-is-asked-to-mount.md) — Create disk takes a filesystem and an attachment takes a mount path the guest agent is asked to mount
- [ADR 0054](./adr/0054-the-guest-agent-runs-the-workloads-probes-and-streams-their-results-and-acts-on-none.md) — The run configuration lists the workload's probes (exec, tcp, http_get); the agent runs them and streams their results with `WatchProbes`, and acts on none.
- [ADR 0055](./adr/0055-a-node-local-disk-grows-offline-or-online-on-a-driver-that-reports-disk-resize-and-the-guest-grows-the-filesystem.md) — a node-local disk grows, offline or online on a Driver that reports disk-resize, and the guest grows the filesystem
- [ADR 0056](./adr/0056-a-node-local-disk-is-snapshotted-into-a-file-beside-the-disks-and-a-new-disk-is-created-from-a-snapshot.md) — a node-local disk is snapshotted into a file beside the disks, and a new disk is created from a snapshot
- [ADR 0057](./adr/0057-a-machine-keeps-its-probes-and-the-daemon-follows-the-agents-results-in-memory-and-streams-each-change.md) — a Machine keeps its probes, and the daemon follows the agent's results in memory and streams each change
- [ADR 0058](./adr/0058-an-os-form-machine-boots-a-node-named-kernel-and-initrd-with-a-command-line-and-disks-attached-at-boot-and-has-no-image-or-guest-agent.md) — an OS-form Machine boots a node-named kernel and initrd with a command line and disks attached at boot, and has no image or Guest Agent (the interim refusal is amended by ADR 0059, "there is no upload by a client" by ADR 0063, and the 2048-byte bound of its command line by ADR 0066)
- [ADR 0059](./adr/0059-each-driver-boots-an-os-form-machine-with-its-own-parameters-before-the-clients-command-line-and-refuses-a-line-the-kernel-would-cut.md) — each Driver boots an OS-form Machine with its own parameters before the client's command line, and refuses a line the kernel would cut (it amends the interim refusal of ADR 0058)
- [ADR 0060](./adr/0060-create-disk-takes-up-to-1-mib-of-contents-for-a-raw-disk.md) — Create disk takes up to 1 MiB of contents for a raw disk
- [ADR 0061](./adr/0061-a-machine-owns-routed-prefixes-accepted-as-source-only-from-its-tap-and-governed-by-its-policy.md) — a Machine owns routed prefixes accepted as source only from its tap and governed by its policy (it amends ADR 0011 and ADR 0012)
- [ADR 0062](./adr/0062-a-machine-created-with-restart-on-boot-that-was-running-when-its-host-went-down-is-started-again-at-the-first-arming-in-the-new-boot.md) — a Machine created with `restart_on_boot` that was Running when its host went down is started again at the first arming in the new boot (it amends ADR 0033)
- [ADR 0063](./adr/0063-a-client-adds-a-boot-set-by-streaming-its-two-files-to-the-node-which-keeps-them-read-only-and-refuses-to-remove-one-a-machine-names.md) — a client adds a boot set by streaming its two files to the node, which keeps them read-only and refuses to remove one a Machine names (it amends ADR 0058)
- [ADR 0064](./adr/0064-a-machine-created-fenced-has-a-fence-of-its-own-that-ends-only-its-vmm-when-it-lapses.md) — a Machine created fenced has a fence of its own that ends only its VMM when it lapses (it adds to the fencing deadline of ADR 0003 and to ADR 0062)
- [ADR 0066](./adr/0066-a-driver-states-the-longest-command-line-a-client-may-give-and-create-machine-refuses-a-longer-one.md) — a Driver states the longest command line a client may give, and Create Machine refuses a longer one (it replaces the 2048-byte bound of ADR 0058)
- [ADR 0067](./adr/0067-the-catalog-of-the-resources-a-machine-names-is-its-own-module-with-its-own-leases-and-the-lifecycle-holds-a-lease-from-a-port.md) — the catalog of the resources a Machine names is its own module with its own leases, and the lifecycle holds a lease from a port
- [ADR 0068](./adr/0068-the-composition-site-chooses-each-ports-adapter-in-one-function-and-checks-the-sections-before-it-builds.md) — the composition site chooses each port's adapter in one function and checks the sections before it builds
- [ADR 0069](./adr/0069-a-client-asks-for-a-machines-address-at-create-and-the-node-gives-it-or-refuses-naming-it.md) — a client asks for a Machine's address at Create, and the node gives it or refuses naming it (it adds to the addressing of ADR 0011)
- [ADR 0070](./adr/0070-mvmd-speaks-the-supervisor-api-of-its-own-release-and-refuses-to-start-beside-a-supervisor-that-speaks-another.md) — mvmd speaks the supervisor API of its own release, and refuses to start beside a supervisor that speaks another (it answers the open question of ADR 0003's upgrade)
- [ADR 0071](./adr/0071-a-start-reconciles-what-it-finds-and-leaves-a-supervisor-no-record-holds-running-as-an-orphan.md) — a start reconciles what it finds, and leaves a supervisor no record holds running as an orphan (it amends ADR 0003's and ADR 0033's end of an unclaimed supervisor)
- [ADR 0072](./adr/0072-a-client-reads-a-disk-no-machine-is-running-or-a-disk-snapshot-as-a-stream-and-creates-a-disk-from-one.md) — a client reads a disk no Machine is running, or a disk snapshot, as a stream, and creates a disk from one (it adds to ADR 0060's Create disk and ADR 0056's snapshots)
- [ADR 0073](./adr/0073-a-machine-carries-the-annotations-its-client-sets-at-create-and-mvmd-keeps-them-opaque-and-unchanged.md) — a Machine carries the annotations its client sets at create, and mvmd keeps them opaque and unchanged (it adds to Create Machine in ADR 0062's list of fields, and to a snapshot's record, ADR 0041)
- [ADR 0074](./adr/0074-the-guest-agents-write-and-patch-follow-no-link-and-a-write-creates-the-missing-directories-of-its-path.md) — the Guest Agent's write and patch follow no link, and a write creates the missing directories of its path (a read, a listing and a search still follow links)

The template for a new ADR is [adr/0000-template.md](./adr/0000-template.md).
