# lib/egressapi

The control API of the egress gateway, `mvm-egress`: the table `mvm-hostd` sets on the gateway over the unix socket `lib/wire.EgressControlSocket`, and a Go client for it (ADR 0081, ADR 0083).

The control API is not a public interface: it is internal to one release, the contract between `mvm-hostd` and the `mvm-egress` of the same release, with no compatibility promise across releases (ADR 0083, Consequences), so [interfaces.md](../../docs/convention/interfaces.md) does not govern it.

- `Table` is the whole table: the address the gateway listens on, the prefixes no destination may resolve into, each `Workspace` with its id, its source address, its destination hosts and its `Binding`s of placeholders to secrets, and each `Secret` the bindings name, by its caller and name, with its destination hosts, its `Value`, whether it may also be put in a request's body or query (both off by default), and its provider: `fixed`, the value put in as it is, or `githubApp`, an installation token of the `GitHubApp` it names, obtained with the value, the App's private key. A `Value` prints as `<set>`, never as itself. `Table.Check` refuses a table whole or returns its `Rules`, the form the gateway answers connections from, which gives each workspace its intercepted destinations, those of its list a secret it binds may also be put in for, and its bindings, each a `Bound` with its secret's destinations, value and opt-ins.
- `ParseDestination` takes a destination host in the grammar of `lib/machineapi`'s `CheckGatewayHost`, stated again here since the gateway imports no API but this one.
- `PUT /v1/table` takes a `Table` and answers 204; `GET /v1/health` answers `Health`; `GET /v1/workspaces/{id}/ca` answers the workspace's CA certificate as an `Authority`, or 404. A refusal is an `ErrorAnswer`, and the client returns it as an `*egressapi.Error`.

It imports no other API of this repository, and it is the only one `egress/` imports. Linked by `egress`, which serves it. The import layers of `tooling/importcheck` also let `host` link it, to set the table.
