# ADR 0098: hostd chooses the address of a Machine that binds a secret and gives it to the egress gateway before the create, so the Machine boots with its CA

> Status: accepted
> Date: 2026-12-12

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

Drafted for #941. It settles the order [ADR 0081](0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md) item 13 leaves open, and amends no item of it.

## Context

- **The CA is the gateway's, per workspace.** mvm-egress makes a workspace's CA when a table first gives the workspace a destination it intercepts (its hosts that a secret it binds goes to). `GET /v1/workspaces/{id}/ca` answers it only after that, and a workspace in a table needs its source address (`lib/egressapi`, `Table.Check`).
- **The guest gets files at its create only.** mvmd writes an image-form Machine's files into its root disk at the create; nothing adds one later. ADR 0081 item 13 puts the CA in the guest that way, with the variables that point at it.
- **mvmd chooses the address unless asked.** `CreateMachine` takes `RequestedIPv4` (mvmd#817), refuses one outside its Machine prefix as invalid and one another Machine holds as a conflict, and otherwise chooses one itself (ADR 0069).

So hostd cannot have the CA for a Machine whose address mvmd has not given yet, and cannot add it after the create.

## Decision

**For a Machine whose gateway binds a secret, hostd chooses the address, gives the gateway the workspace at that address, reads its CA, and creates the Machine at that address with the CA in its files.**

1. **Only a Machine that binds.** One whose gateway binds nothing has no intercepted destination and no CA: mvmd chooses its address, and hostd gives the gateway its workspace after the create.
2. **The choice.** The first IPv4 address of mvmd's Machine prefix that is not the prefix's own or broadcast address, not the machine gateway, and not an address of a Machine mvmd lists or of a workspace hostd holds.
3. **One at a time.** The choice, the table and the create run under one lock in hostd, so two creates on one host never choose the same address.
4. **mvmd is the backstop.** An address mvmd refuses as another Machine's is replaced by the next free one, 8 tries at most; a prefix with no free address left is 503.
5. **Undo.** A create that fails after the table was set takes the workspace off the gateway again.

## Options considered

- **(b) Create, delete and create again.** The first create would learn the address and the second would carry the CA. The second create can lose the address to another Machine between the two, every create that binds pays a second create and delete, and the first Machine's root disk is made only to be thrown away.
- **(c) Let the gateway make a CA before the workspace has a source.** This changes `lib/egressapi` and the gateway's rule that a CA belongs to a workspace in the table. A CA that exists with no workspace needs its own lifetime and removal, which the gateway does not have.
- **(d) Attach the CA as a disk, as the OS form's seed is.** A disk can be added after mvmd gives the address. But the image form's guest has no step that reads such a disk into its trust store, so the guest agent and the image contract would both have to change, and a disk per Machine would be added for two small files.

## Consequences

- A create that binds a secret waits on the creates before it on the same host, from the address choice to mvmd's answer. The image is pulled before the lock, so the wait does not include the pull.
- hostd reads mvmd's Machine prefix and Machines at each such create.
- A resumed Machine keeps the CA its snapshot holds, which a gateway that made the workspace again does not hold; #1005 tracks it.

## Signs the decision was wrong

- Creates that bind secrets queue on a busy host until they reach their timeout.
- mvmd refuses addresses often enough that creates use up their tries while the prefix still has room.
