# lib/routeapi

The route API: the routing table a proxy answers from. orch derives it and puts it to each proxy host through the host API (`PUT /v1/routes`, `lib/hostapi`), `mvm-hostd` writes what it took to `lib/wire.ProxyRoutesFile`, and `mvm-proxy` reads that file.

- `Route` is one name a proxy answers, and `Route.Check` the one definition of a route a proxy takes: orch refuses an alias, and hostd a table, by it before either reaches a proxy.
- `Table` is the routing table with its revision, its send time and the callers' trust (`CallerTrust`); `File` is the table as hostd writes it, with the time it took it and the host's mesh address.

It imports no other API of this repository, and it is the only one `proxy/` imports, so the proxy depends on the routes and on nothing that hostd or orch serve (ADR 0079). Linked by `lib/hostapi`, `host`, `orch` and `proxy`.
