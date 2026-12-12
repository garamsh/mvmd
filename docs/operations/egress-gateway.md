# Secrets through the egress gateway

What a host needs for its Machines to reach their hosts through the egress gateway, how a caller puts a secret and binds it, which clients work with what hostd puts in a Machine, and what to do for a client that does not. Why the gateway behaves as it does is [naru/egress.md](../architecture/naru/egress.md) and [ADR 0081](../architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md).

Checked by reading garamsh/mvmd at commit 47896d544bf0556361c0e5beca488af31f1cf310. The fleet scenarios in `tooling/qemu/fleet/egress_test.go` run these steps on Debian 13 package hosts, one on a single host and one under orch, but no run is recorded yet (#945).

## What the host needs

- **The gateway's package and unit.** `mvm-egress` is installed with `mvm-hostd`, which depends on it ([install.md](./install.md), step 2). `mvm-hostd.service` wants `mvm-egress.service`, so starting hostd starts it, and `systemctl is-active mvm-egress` prints `active`.
- **`--machine-gateway`** in `MVM_HOSTD_ARGS`, set to mvmd's `network.ipv4_gateway` ([install.md](./install.md), step 5). The gateway listens there, on port 3128. Without the flag hostd refuses a Machine's create with 501 and names the flag. `mvmctl setup single-host` sets it from the template ([naru/set-up-a-single-host.md](./naru/set-up-a-single-host.md)).
- **`--management-prefix`** on a host that serves other people's Machines. With it, hostd's table `inet naru` admits a Machine's own address at the gateway's port and drops everything else there, host processes included. Without it, which is single-host mode, the port is open to the host's processes and to the LAN wherever it routes to the gateway's address. The gateway still forwards nothing for them, since no workspace has their source address ([naru/host.md](../architecture/naru/host.md) §The egress gateway).
- **`--forbidden-prefix`** for each prefix of the host's LAN on such a host ([install.md](./install.md) §Keep Machines off the host's LAN). The gateway refuses a name that resolves into one. It does not yet refuse a name that resolves into the Machine prefix, the management prefix or the mesh pool, as ADR 0081 item 3 has it (#1025).
- **The destinations' CAs in the host's trust store.** The gateway verifies a destination's certificate against the host's trust store before it puts a secret in, and answers 502 when it does not verify. hostd copies the host's roots into each Machine's CA bundle when it creates the Machine. A destination with a private CA needs that CA installed on the host before the Machine is created. On Debian, put it in `/usr/local/share/ca-certificates/<name>.crt` and run `update-ca-certificates`. Then run `systemctl restart mvm-egress`, because Go's `crypto/x509` reads the system roots once per process (`systemRootsPool` in `src/crypto/x509/root.go`, Go 1.27.4).

## Put a secret and bind it

A caller does this through the Machine API, as the caller its certificate names. Orch's API and a single host's API at `https://127.0.0.1:7600` take the same calls ([naru/machines.md](../architecture/naru/machines.md), MA-51 to MA-53). The examples use the caller's files that `mvmctl setup single-host` writes. A Go caller uses `lib/machineapi` (`PutSecret`, `CreateMachine`).

1. **Put the secret:** `PUT /machines/v1alpha1/secrets/<name>`, with the value and the hosts it may be put in for. Keep the value off the command line, where the process list and the shell's history hold it. Write the body to a file of mode 0600 and send that file:

   ```
   curl --cert tls.crt --key tls.key --cacert ca.crt -X PUT -H 'Content-Type: application/json' \
     --data-binary @token.json https://127.0.0.1:7600/machines/v1alpha1/secrets/token
   ```

   Here `token.json` is `{"value":"<the token>","hosts":["api.github.com"]}`. A host is a DNS name, optionally with a port, 443 when absent, and a leading `*.` matches one or more labels. The answer is 201 the first time and 200 after that. The answer, and a later `GET`, hold `<set>` in place of the value. Putting the secret again replaces the value, and the Machines that bind it get the new one without being created again.
2. **Bind it in the Machine's spec.** `gatewayHosts` lists every host the Machine may reach through the gateway, with or without a secret. `secretBindings` pairs each placeholder the Machine sends with a secret's name:

   ```
   "gatewayHosts": ["api.github.com", "github.com", "proxy.golang.org"],
   "secretBindings": [{"placeholder": "GITHUB_TOKEN_PLACEHOLDER", "secret": "token"}]
   ```

   The Machine holds only the placeholder: put it where the client sends the token, such as an `Authorization` header or git's `http.extraHeader`. The gateway puts the value in place of the placeholder only in a request's header values, only to a host on both lists, and only over TLS it verified. A request it reads that carries the placeholder to a host the secret is not allowed for is refused with 403 and not forwarded. Inside a tunnel it reads nothing, so there the placeholder goes as sent and the value never does. A secret's `body` or `query` turns those on for a host that does not echo what it is sent ([naru/egress.md](../architecture/naru/egress.md) §Where a secret is put in).
3. **Under orch**, the Machine stays `pending` until its host has taken the secrets it binds. Its reason names the host. A host with no gateway never takes them ([naru/machines.md](../architecture/naru/machines.md) §The gateway's secrets).

A host of `gatewayHosts` that no bound secret goes to is a tunnel: the gateway checks the destination, records the connection and reads nothing in it.

## What hostd puts in the Machine

Each is set unless the spec sets it ([naru/host.md](../architecture/naru/host.md) §The egress gateway):

| Variable | Value |
|---|---|
| `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` | `http://<machine gateway>:3128` |
| `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` | `/etc/mvm-egress/ca-bundle.pem`: the Machine's CA and the host's roots |
| `NODE_EXTRA_CA_CERTS` | `/etc/mvm-egress/ca.pem`: the Machine's CA alone |

The guest needs no resolver for these hosts, since the gateway resolves the names.

## Clients

- **curl and git** need no configuration beyond those variables: curl 8.14.1 and git 2.47.3, as Debian 13 ships them (`tooling/debian/fetch.sh`, `DEBIAN_CLIENT_DEBS`), with `https://` URLs. The fleet scenarios run them unmodified. git sends the placeholder with `git -c http.extraHeader="Authorization: Bearer <placeholder>"`.
- **Another client** works without configuration when it reads `HTTPS_PROXY` (or `https_proxy`) and takes its trust roots from one of the files above through the variable it reads. The rest, check in the client's own documentation for the version in the image.
- **A client that reads neither variable** gets the same two settings in its own configuration: the proxy `http://<machine gateway>:3128` and the CA file `/etc/mvm-egress/ca-bundle.pem`.
- **A client that can send `http://` URLs** may send plain HTTP to the gateway in place of `https://`. The gateway opens verified TLS upstream for a host a bound secret goes to, so the client needs no CA ([naru/egress.md](../architecture/naru/egress.md) §`http://` in absolute form).
- **What the gateway cannot carry** gets a direct exception. That covers a connection that is not HTTP and cannot use an HTTP proxy, as many database drivers cannot, and a client that speaks only HTTP/2 to a host a bound secret goes to, since the gateway offers only HTTP/1.1 there. A direct exception is an egress rule of the spec's `networkPolicy`, with the prefix, protocol and ports, which the Machine reaches directly, past the gateway ([ADR 0081](../architecture/adr/0081-a-machines-outbound-requests-go-through-an-egress-gateway-at-its-hosts-machine-gateway-address-which-puts-in-secrets-held-outside-the-machine-for-the-hosts-each-is-allowed-for.md) items 2 and 14). Its credential then goes in the spec's `env` or `files`, and the gateway puts no secret in. A rule that overlaps a forbidden prefix is refused `egress-forbidden`. ssh reaches a host of the list through the gateway as a tunnel, with a `ProxyCommand` that sends a `CONNECT`.

## Read what the gateway did

`journalctl -u mvm-egress` on the Machine's host holds one line for each tunnel (`egress tunnel`), each request it forwarded (`egress request`) and each refusal (`egress refused`). Each line has the source address, `workspace=<the Machine's id>`, the method, the host and port, and the outcome. A forwarded request also names the secrets put in, as `secrets=[<caller>/<name>]`, and a refusal its status and reason. No line holds a value, a header value, a path or a query.

With the gateway stopped, a Machine reaches nothing but its direct exceptions. Once the gateway runs again, hostd gives it its table within 5 seconds ([naru/egress.md](../architecture/naru/egress.md) §Fail closed).
