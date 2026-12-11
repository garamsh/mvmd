# lib/connlimit

Bounds the connections a server holds at once, in all and from each client address, so one client cannot take every slot.

- `connlimit.New(total, perSource)` returns a `Limiter` that holds at most `total` connections and at most `perSource` from one address.
- `Acquire(addr)` takes a slot for a connection from `addr`, or reports false when the server or `addr` is at its limit; the caller closes that connection. `Release(addr)` gives the slot back when the connection closes.

Linked by `host` (the exposure proxy) and `proxy` (`docs/architecture/naru/structure.md`). It imports only the standard library.
