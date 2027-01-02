# Transparent vault (experimental)

The default `vault.proxy: native` needs no TLS interception. Choose
`mitm` for tasks whose applications need to keep their normal HTTPS
endpoints, or to inspect allowed web traffic. Install the `mitm` extra
in the environment that runs the supervisor, then recreate the task:

```yaml
experimental: true
services:
  mode: socket
vault:
  proxy: mitm
  mitm_scope: providers
  mitm_observability: "off"
```

This is task wiring, not a system proxy. Use crun, `nsenter`, and Shield's live
dnsmasq/nftset tier. The executor supplies the provider roster and
per-task phantom tokens. The sandbox's standalone service setup does
not infer provider endpoints or activate interception on its own.

| Scope | What Shield redirects |
|---|---|
| `providers` | HTTPS to authorized API routes, including addresses shared with other domains. Other traffic normally goes direct. |
| `all` | Provider routes plus admitted public TCP port 80 and 443 traffic. Not SSH, arbitrary TLS, or all network protocols. |

In either scope the firewall checks the original destination first. The
task still uses dnsmasq. Relay-only API names receive a synthetic answer,
not a new grant to connect to the provider IP. Shared domains retain
ordinary DNS. UDP 443 is blocked on intercepted routes, not proxied.

## What crosses the boundary

One supervisor per task starts the listener in the task network namespace.
In TCP mode the helper hands its listeners to the host child and exits.
In socket mode it relays bytes over anonymous Unix sockets, lending the
original TCP descriptor for the kernel's destination lookup. It has no
need for proxy settings or keys. No permanent host service is required.

The host child uses mitmproxy's transparent protocol layers without an
explicit proxy listener. It checks SNI, HTTP authority and port on each
request. Ordinary upstream traffic requires Shield's hostname policy and
uses the original destination, never a new address from an HTTP header.
A provider request with a phantom goes to the task's vault broker, which
validates the live grant and the selected route's HTTPS origin before
injecting a credential. Only the broker needs the credential database.
When the proxy stops, the firewall does **not** retry redirected traffic
directly.

A task trusts a read-only public bundle. Its CA key stays in the sandbox
state directory at `mitm/<container-name>/` across restarts. Use native
mode if a client pins certificates or ignores the supplied trust configuration.

## Changing an existing task

Changing `vault.proxy` or `vault.mitm_scope` affects newly created
containers only. A restart or Shield policy reload updates the eligible
provider hosts but keeps the container's original proxy and scope. For
example, after switching to `mitm`, an existing native task still uses
the native forwarder. **Recreate the task container to switch.**

An existing MITM task still needs the experimental flag, Shield, vault
protection and the `mitm` extra, even after switching back to `native`.
Restart and reload refuse to reuse it if `services.mode` or
`vault.mitm_observability` changed, or if its trust bundle, Shield state
or supervisor configuration is missing. Restore the original settings or recreate the container.

## Observation

- `off` adds no flow log or history. Normal Shield and credential audits
  are separate.
- `metadata` records time, flow ID, host, port, method and response status,
  without headers, path or query. Refusals omit the untrusted authority.
- `capture` adds base64 samples of up to 16 KiB per HTTP body or WebSocket
  message. Bodies are streamed, not held until completion.

The host-only `observation.jsonl` beside the task CA is mode 0600.
Recording stops at 8 MiB; task teardown removes the directory. Treat
captures as sensitive: even without authorization headers they may
include prompts, responses, or secrets supplied directly by applications.
