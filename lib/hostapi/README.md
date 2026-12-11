# lib/hostapi

The request and response types of the host API that `mvm-hostd` serves, and a Go client for it.

The host API is not a public interface: it is internal to one release, the contract between `mvm-hostd` and the orch and tools of the same release, with no compatibility promise across releases (naru ADR 0145). A caller outside this repository uses the Machine API.

- `hostapi.NewClient(base, httpClient)` returns a client; the caller's `http.Client` carries its mTLS identity.
- A refusal or failure is a `*hostapi.Error` carrying the status, the message and the fields it names.
- `hostapitest` is the conformance test of the host API: it drives an implementation through the client alone (naru ADR 0107).

- `PUT /v1/routes` takes the routing table orch is to put to a proxy host, a `lib/routeapi.Table`, and answers `RoutesAnswer`. The table's own types are in `lib/routeapi`, so mvm-proxy reads them without this package.

Linked by `host`, which serves these types, and by `orch`, `mvmctl` and `tooling/qemu`, which call them.
