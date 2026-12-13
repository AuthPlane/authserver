# Hardened Deployment — Production Posture Settings

## What this is about

authserver ships with defaults that prioritize integrator ergonomics and availability — sensible for development, small teams, and the MCP-client integration paths the project is built around. For production deployments where you want stricter behavior at the cost of some convenience, there are a few knobs to flip. This guide lists them, explains the trade-off, and gives the env var to set.

These are not bugs in the defaults. The defaults exist because:
- a stricter setting would break out-of-the-box MCP integrations
- a stricter setting trades availability for security in a way only the operator can decide

But for a hardened production posture, you almost certainly want to flip them.

---

## OAuth: require explicit scope (`oauth.require_scope`)

**Default:** `true` (strict, RFC 6749 §3.3-compliant — reject `/authorize` requests that omit `scope`).

**Loose mode (`false`):** an authorize request without `scope` defaults to the resource's full registered scope set. This exists for MCP clients that omit `scope` from their authorize requests; rather than issuing a zero-scope token that opaquely fails on every tool call, the AS substitutes the catalog. A warning is logged on each substitution.

**Recommendation:** keep the default. If you have to set `false` for a specific MCP integration, set it explicitly in config so the choice is visible and audit it periodically.

```yaml
oauth:
  require_scope: true
```

```bash
AUTHPLANE_OAUTH_REQUIRE_SCOPE=true
```

When `require_scope=false` is observed at startup, the server logs:

```
WARN oauth.require_scope=false: authorize requests without scope default to the resource's full registered scope set; production deployments should set AUTHPLANE_OAUTH_REQUIRE_SCOPE=true
```

---

## Session: fail closed on transient store errors (`session.fail_closed`)

**Default:** `true` (fail-closed) since the 2026-05-18 follow-up audit. Any non-`ErrUserNotFound` error from the user store during the session middleware's user-existence check clears the cookie and the request continues anonymously (downstream handlers redirect to `/login`). A disabled or deleted user cannot ride out a DB outage with a still-valid cookie.

**Override to `false`:** keep the cookie on transient store errors so brief DB outages don't log every user out. Choose this only when uninterrupted browser sessions during outages matter more than immediate revocation of disabled accounts.

```yaml
session:
  fail_closed: true   # default
```

```bash
AUTHPLANE_SESSION_FAIL_CLOSED=false   # opt OUT of secure default
```

Both modes log loudly on the transient error so operators can see the rate:

```
ERROR session: user existence check failed  fail_mode=open  user_id=...
ERROR session: user existence check failed  fail_mode=closed  user_id=...
```

Operators that explicitly set `false` get a startup WARN:

```
WARN session.fail_closed=false explicitly overrides the secure default (true); transient user-store errors will keep sessions valid
```

---

## CIMD: keep SSRF address filtering on (`cimd.allow_private_addresses`)

**Default:** `false`. Client ID Metadata Document fetches go out to a URL supplied by the party registering, so every fetch is validated twice: the URL's host is checked for IP literals and `localhost`, and every address the host resolves to is checked again at dial time. The dial-time check is the complete one: it refuses every range in the IANA special-use registries, loopback and RFC 1918 through CGNAT (`100.64.0.0/10`), the TEST-NETs and reserved space (`240.0.0.0/4`, `2001:db8::/32`). The URL check catches a subset — it uses the standard library's loopback/private/link-local/unspecified predicates, so an IP literal in one of the wider reserved ranges passes it and is stopped at the dial instead. Both layers read the same key.

**Override to `true`:** turn address filtering off so a document can be served from the machine or network you are developing on — loopback, a container network (`172.18.x.x`), a Kubernetes ClusterIP (`10.x`), a VM on the LAN (`192.168.x`). This also makes the cloud metadata endpoint at `169.254.169.254` reachable, which is the one consequence worth reading twice. Local development only, and enforced as such: the server refuses to start with this on unless `server.issuer` is localhost, the same rule `cimd.require_https: false` carries.

```yaml
cimd:
  require_https: true          # default — keep it
  allow_private_addresses: false # default — keep it
```

```bash
AUTHPLANE_CIMD_ALLOW_PRIVATE_ADDRESSES=true   # opt OUT of secure default
```

**These two keys are independent.** `require_https` governs the URL scheme and nothing else; `allow_private_addresses` governs address filtering and nothing else. Setting `require_https: false` to serve a document over `http://` does not weaken SSRF protection, and relaxing addresses does not permit `http://`. Assuming otherwise was the defect this split fixed: before it, one flag silently governed both.

On a localhost issuer, where it is permitted, setting `true` gets a startup WARN:

```
WARN cimd.allow_private_addresses=true (AUTHPLANE_CIMD_ALLOW_PRIVATE_ADDRESSES): CIMD document fetches may target private and reserved addresses, including loopback, RFC 1918 space and the cloud metadata endpoint at 169.254.169.254
```

---

## OIDC: reaching an IdP on a private network (`oidc.allow_private_addresses`)

**Default:** `false`. Every fetch to the upstream IdP (discovery, JWKS, token, userinfo) goes through the same SSRF-safe transport as CIMD, so an IdP on loopback, RFC 1918 space or a link-local address is refused. Config validation refuses an `oidc.issuer` on `localhost` or a literal private IP and names this setting; a hostname that resolves to a private address fails at the startup discovery fetch with `ssrf: blocked connection to private IP`, and that error names it too.

**Override to `true`:** when the IdP runs on the same host, in a docker-compose network or inside the cluster (Keycloak, Dex, Authentik). Unlike `cimd.allow_private_addresses`, this is allowed with a production `server.issuer`: the addresses come from your own `oidc.issuer` and the IdP's discovery document, never from a caller. Link-local addresses stay refused even with the setting on, so a discovery document that points an endpoint at the cloud metadata service (`169.254.169.254`, `fd00:ec2::254`, Alibaba Cloud's `100.100.100.200`, Oracle Cloud's legacy `192.0.0.192`, a link-local address carried in a NAT64 `64:ff9b::/96` or 6to4 `2002::/16` address, and the local-use NAT64 `64:ff9b:1::/48` and Teredo `2001::/32` ranges) is still blocked; such a fetch fails with `ssrf: blocked connection to link-local IP`. Enable it only for an IdP you run and trust. It relaxes addresses, not the scheme: `oidc.issuer` must still use `https://` unless its host is `localhost`, so give an in-cluster IdP a TLS listener.

```yaml
oidc:
  issuer: https://keycloak.auth.svc.cluster.local/realms/main
  allow_private_addresses: true
```

```bash
AUTHPLANE_OIDC_ALLOW_PRIVATE_ADDRESSES=true
```

While it is on, `serve` logs a startup WARN:

```
WARN oidc.allow_private_addresses=true (AUTHPLANE_OIDC_ALLOW_PRIVATE_ADDRESSES): fetches to the upstream IdP may target loopback, RFC 1918 and other private addresses. Link-local addresses, including the cloud metadata endpoint at 169.254.169.254, stay blocked.
```

---

## Broker providers on a private network (`connect.allow_private_addresses`)

**Default:** `false`. The server's calls to Broker providers (the code exchange on the connect callback, the refresh on vend, and revoke, for the `oauth` and `service_account` protocols) go through the same SSRF-safe transport, so a provider whose token or revoke URL is, or resolves to, loopback, RFC 1918, CGNAT, ULA or a link-local address is refused. An IP in the URL fails with `oauth: URL points to a non-routable address`; a name that resolves to a private address fails with `ssrf: blocked connection to private IP`. The connect callback then fails and no connection is stored.

**Override to `true`:** when a provider runs on your own network (GitLab, Jira Data Center, an internal OAuth server). Like `oidc.allow_private_addresses`, it is allowed with a production `server.issuer`: provider URLs come from admin configuration, never from a caller. Link-local and cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, Alibaba Cloud's `100.100.100.200`, Oracle Cloud's legacy `192.0.0.192`, a link-local address inside a NAT64 or 6to4 address, and the local-use NAT64 `64:ff9b:1::/48` and Teredo `2001::/32` ranges, whose IPv4 target cannot be checked) stay refused, at the URL check and at the dial. A refusal names the setting when the setting would lift it, and the failure log carries `ssrf_blocked=private` or `ssrf_blocked=link_local`. Anyone who can create or edit a Broker provider can then point the server at an internal service, so keep admin access tight while it is on.

```yaml
connect:
  allow_private_addresses: true
```

```bash
AUTHPLANE_CONNECT_ALLOW_PRIVATE_ADDRESSES=true
```

While it is on, `serve` logs a startup WARN:

```
WARN connect.allow_private_addresses=true (AUTHPLANE_CONNECT_ALLOW_PRIVATE_ADDRESSES): Broker provider token and revoke calls may target loopback, RFC 1918 and other private addresses. Link-local addresses, including the cloud metadata endpoint at 169.254.169.254, stay blocked.
```

---

## Admin port: network isolation

Without `admin.api_key` on a localhost issuer, `admin.address: ":9001"` listens on `127.0.0.1` only; an address with a host is used as written. `admin.idle_timeout` (default `120s`) sets how long the admin listener keeps an idle keep-alive connection; raise it above the idle reuse window of any proxy in front. The admin port (`/admin/*`, default `:9001`) wraps every JSON API route in API-key middleware with constant-time comparison. The following surfaces on the same port are intentionally NOT API-key-protected:

- `/metrics` — Prometheus scrape; standard convention is unauthenticated
- `/admin/ui/*` — static SPA bundle; auth happens in-app via `/admin/auth/verify`

The model assumes the admin port is on a private network or otherwise network-isolated from untrusted callers. If you expose the admin port directly to the internet, `/metrics` becomes an information-disclosure surface (token-issuance rates, denial reasons, internal SLO data) and the static SPA assets become a fingerprinting surface.

**Recommendation:**
- Bind the admin port to `127.0.0.1` or a private interface (`admin.address: "127.0.0.1:9001"`)
- Reach it over SSH tunnel, VPN, or behind an authenticating reverse proxy
- If you must expose it publicly, put it behind a reverse proxy that requires authentication on `/metrics` and `/admin/ui/*`, and audit the API-key value lifecycle (rotation, storage)

The API-protected routes (`/admin/clients`, `/admin/users`, `/admin/keys`, etc.) are safe to expose because the API key is constant-time-checked, but the unauthenticated surfaces still need network isolation.

---

## Request size limits

Both listeners refuse request headers over 32 KiB, request line included,
with `431 Request Header Fields Too Large` (a CORS preflight from an allowed
origin is answered before this check). A DPoP proof over 8 KiB is refused with
`400 invalid_dpop_proof` before it is parsed. Form bodies on the token,
revocation and introspection endpoints are limited to 64 KB. These limits are
fixed and bound how much an unauthenticated caller can make the server buffer
or parse; they have no config keys.

Set your reverse proxy's header limit at or below 32 KiB for the AuthPlane
hosts (nginx's default `large_client_header_buffers 4 8k` already is).
A proxy with a larger limit (Envoy and Istio default to 60 KiB, cloud load
balancers to about 64 KB, Traefik and Caddy to 1 MB) passes such requests
on, and AuthPlane answers `431` with a plain-text body. Up to about 68 KiB
of headers AuthPlane logs a `request headers too large` warning naming the
largest headers and counts the response in `authserver_http_requests_total`
with `http_status_code="431"`; the bundled `RequestHeadersTooLarge` alert
fires when more than five arrive within 15 minutes. Larger header blocks are refused by
Go's HTTP server before AuthPlane runs and show only at the proxy, so on a
proxy that allows more than 64 KB, also alert there on `431` responses (and
`502`s, if the proxy turns an upstream `431` into one) for the AuthPlane
hosts. The usual cause is cookies from other applications on a shared
parent domain; serving AuthPlane on its own host avoids it. See [Error codes](../../reference/error-codes.md#431-request-header-fields-too-large).

---

## Container image: digest-pinned bases

`build/Dockerfile` pins both stages by digest, not only by tag —
`golang:1.27.5-alpine@sha256:…` for the builder and
`gcr.io/distroless/static-debian13:nonroot@sha256:…` for the runtime — so a
tag that is re-pushed upstream cannot change what the image is built from.
Dependabot bumps the digests. To confirm what a shipped image was built
from, read the `FROM` lines in the tagged source tree and compare the runtime
digest against `docker buildx imagetools inspect
gcr.io/distroless/static-debian13:nonroot`. Pin the *shipped* image the same
way in your own manifests; see [Verifying releases](verifying-releases.md).

---

## Quick checklist

```yaml
oauth:
  require_scope: true       # default — keep it

session:
  fail_closed: true         # default — keep it

cimd:
  require_https: true            # default — keep it
  allow_private_addresses: false # default — keep it

admin:
  address: "127.0.0.1:9001" # not 0.0.0.0 in production
```

Set via environment for 12-factor deployments:

```bash
AUTHPLANE_OAUTH_REQUIRE_SCOPE=true
AUTHPLANE_SESSION_FAIL_CLOSED=true
AUTHPLANE_ADMIN_ADDRESS=127.0.0.1:9001
```
