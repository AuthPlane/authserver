# Changelog

All notable, user-facing changes to authserver are documented here —
operator-impact and wire-shape changes only. The format follows
[Keep a Changelog](https://keepachangelog.com/); dates are ISO 8601.

## [0.2.5] — 2026-12-10

Security release. It fixes the JWT bearer grant (`urn:ietf:params:oauth:grant-type:jwt-bearer`)
so that an XAA policy can no longer widen a token past the client's
registered scope and the assertion's scope, and it seals the upstream
sign-in `state` so a callback URL no longer exposes the PKCE verifier. It
also adds sign-in through Facebook and other plain OAuth 2.0 providers
(`oidc.protocol: oauth2`), an identity provider on a private or
in-cluster address (`oidc.allow_private_addresses`) and Broker providers
on a private network (`connect.allow_private_addresses`), and the server now
refuses to start when the upstream identity provider changed on a database
with federated users. It
brings in security fixes from the 0.3.0 line (user and client deletion
revoke every token, introspection is not cacheable, the Admin API bounds
request time, the admin console's script policy is hash-only, and more), the
fixes from a full review of the release (public clients' refresh tokens are
bound to their DPoP key, admin changes to cross-app access are audited, and
more), and every dependency at its latest release. New config keys under
`oidc:`, `connect.allow_private_addresses` and `admin.idle_timeout`, one new command (`authserver oidc rebind`)
and ten new audit actions; no schema migrations or metric names.

### Added

- **Tested with Okta Cross App Access.** Authplane redeems ID-JAGs issued by
  a real Okta org (Enterprise-Managed Authorization) with the JWT bearer
  grant, and refuses replays, a mismatched client and tampered signatures;
  checked on SQLite and PostgreSQL. The Okta guide
  (`docs/guides/federation/xaa-with-okta.md`) now walks through the tested
  Okta setup instead of the `xaa.dev` playground, and
  `demo/okta-xaa-live/` runs the same check against your own Okta org. No
  server change.

- **Sign in with Facebook, or any plain OAuth 2.0 provider.** Upstream
  login used to accept only OpenID Connect providers. With
  `oidc.protocol: oauth2` it works with a provider that has no discovery
  document or ID token: Authplane redirects to `oidc.authorization_endpoint`
  with PKCE S256, exchanges the code at `oidc.token_endpoint`, and reads the
  user from the JSON `oidc.userinfo_endpoint` with the access token, which it
  then drops. `oidc.claims.subject`, `oidc.claims.email` and
  `oidc.claims.name` name the members to read (the subject may not be one
  the user can edit), `oidc.token_endpoint_auth_method` selects
  `client_secret_basic` (default; under `oauth2` the id and secret are
  form-urlencoded first, as RFC 6749 section 2.3.1 requires) or
  `client_secret_post`, and
  `oidc.userinfo_appsecret_proof` sends Facebook's `appsecret_proof`. Users
  are provisioned and found again by that subject, never linked by email.
  See the new Facebook recipe in `docs/guides/federation/facebook.md`.
- **Sign in with GitHub, tested live.** The plain OAuth 2.0 sign-in has a
  generic guide (`docs/guides/federation/oauth2.md`) with a page per
  provider: Facebook and GitHub (`docs/guides/federation/github.md`). GitHub
  sign-in was tested against a real GitHub OAuth app, including that GitHub
  refuses a code sent with the wrong PKCE verifier. No server change.

- **Startup refuses an upstream identity provider switch.** Only one upstream
  is supported and federated users are keyed by its subject, so pointing a
  database at another upstream would lock its users out or sign a new user
  in to someone else's account. The server records the upstream on first
  start and refuses to start when `oidc:` names a different one (another
  issuer; under `oauth2`, another userinfo host or `client_id`) while
  federated users exist. `authserver oidc rebind --confirm` binds the
  database to the configured upstream when it is the same provider under a
  new address.
- **Sign in through an identity provider on a private network.** Every
  request to the upstream identity provider goes through the server's
  outbound address guard, so an IdP on the same host, in a docker-compose
  network or inside the cluster (Keycloak, Dex, Authentik on a ClusterIP)
  was refused and `serve` stopped at startup with
  `ssrf: blocked connection to private IP`. The new
  `oidc.allow_private_addresses` setting (env
  `AUTHPLANE_OIDC_ALLOW_PRIVATE_ADDRESSES`, Helm
  `config.oidc.allow_private_addresses`, default `false`) lets those requests
  reach loopback, RFC 1918 and other private addresses, and with
  `oidc.protocol: oauth2` lets the three configured endpoints name one.
  Link-local addresses, where the cloud metadata endpoint lives, stay
  blocked. The issuer must still use `https://` unless its host is
  `localhost`; the setting relaxes addresses, not the scheme. It is allowed
  with a production `server.issuer`, and `serve` logs a warning while it is
  on. Without it, an `oidc.issuer` on `localhost` or a
  private IP is refused at config validation and a name that resolves to a
  private address fails at startup; both errors name the setting. See
  `docs/guides/deploy/hardened-deployment.md`.
- **Connect a Broker provider on a private network.** The server's calls to
  a Broker provider (code exchange on the connect callback, refresh on vend,
  revoke) refused any provider on loopback or a private address, so a service
  the company hosts itself (GitLab, Jira Data Center, an internal OAuth
  server) could not be connected: the connect callback failed with
  `oauth: URL points to a non-routable address`. The new
  `connect.allow_private_addresses` setting (env
  `AUTHPLANE_CONNECT_ALLOW_PRIVATE_ADDRESSES`, Helm
  `config.connect.allow_private_addresses`, default `false`) lets those calls
  reach loopback, RFC 1918 and other private addresses, for the `oauth` and
  `service_account` protocols. Link-local addresses, where the cloud metadata
  endpoint lives, stay blocked under it, and a provider URL on a link-local
  address now fails with its own message. It is allowed with a production
  `server.issuer`, and `serve` logs a warning while it is on. Provider URLs
  are set through the Admin API, so while it is on an Admin API key holder can
  make the server send token and revoke requests to an internal service; keep
  it off unless a provider needs it. A refused provider call now names the
  setting, and failed upstream revokes are logged. See `docs/guides/deploy/hardened-deployment.md`.
- **Fewer metadata routes through the outbound address filter.** With
  `oidc.allow_private_addresses` or `connect.allow_private_addresses` on,
  Oracle Cloud's legacy metadata address `192.0.0.192` is refused like
  link-local addresses. With or without those settings, the filter now judges
  the IPv4 address a NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`) address
  carries, and refuses the local-use NAT64 (`64:ff9b:1::/48`) and Teredo
  (`2001::/32`) ranges, which can carry a private or metadata address it
  cannot see.

### Security

- **A blank `scope` on the JWT bearer grant no longer widens the token.**
  When the identity provider had an XAA policy that lists scopes, a token
  request whose `scope` parameter was made only of whitespace (for example
  `scope=%20`) was read as "no scope requested", and the policy's whole
  scope list was issued, including scopes the client is not registered for
  and the assertion does not carry. A client holding a valid assertion could
  use this to get scopes it was never granted. A blank `scope` now counts as
  omitted, and the policy's result is held to the client and assertion
  scopes. Deployments with
  no XAA policy, or whose policies all leave `scopes` empty, were not
  affected.

- **Upstream sign-in no longer exposes the PKCE verifier in URLs.** The
  `state` that `/oidc/start` sends to the identity provider carried the
  PKCE verifier and the browser-binding value in readable form, protected
  only against change. Anyone who saw a callback URL (browser history,
  proxy or IdP logs, a `Referer`) could rebuild the binding cookie and
  replay the sign-in while the state was fresh. The state is now sealed
  with AES-256-GCM under a key derived from the state key, and the binding
  cookie is `__Host-authserver_oidc_state` with `Path=/` whenever the
  session cookie is `Secure`, so a sibling subdomain cannot plant or shadow
  it; a callback with two state cookies is refused. `redirect` on
  `/oidc/start` is now limited to 944 bytes (400 above that). The fix takes
  effect once no server of an older version answers `/oidc/callback`; a
  sign-in in flight during the upgrade fails once and can be retried.

- **A keyless admin port no longer listens on every interface.** With no
  `admin.api_key` and a localhost issuer, the admin server listened on
  `:9001`, so anyone on the same network could fetch `/metrics` and the
  console's static files (every admin API call was still refused with
  `401`). It now listens on `127.0.0.1` when `admin.address` leaves the host
  out, and logs a warning that says so. An address with a host is used as
  written; `0.0.0.0:9001` still listens everywhere, with a warning.

- **Deleting a user, or forcing them out, revokes their tokens where every
  server sees it.** `user delete --force` revoked the user's refresh
  families but not their access tokens, which introspection kept answering
  for from each server's 60-second user cache, so a deletion made with the
  CLI left them active for up to a minute. Deletion and `user force-logout`
  (CLI and admin API) now revoke the user's refresh families, then denylist
  every access token tracked for any family of the user, whatever its
  status (force-logout covered only active families, and stopped at 500),
  then revoke the user's Mint issuances with every token exchanged from
  them. Each step is safe to repeat, and a store failure fails the command,
  where force-logout used to log a warning and report success with tokens
  still live. On PostgreSQL the user row is locked before the delete, so no
  refresh family can be created between the check and the delete.

- **Force-deleting a client denylists its access tokens.** `DELETE
  /admin/clients/{id}?force=true` revoked the client's refresh-token
  families but left the access tokens they had issued valid until expiry.
  Deleting a client now denylists the access tokens of all its families and
  marks their issuance rows revoked before the client goes. Revoking a
  token or a family also marks its issuance rows, in the same transaction,
  so the Admin UI no longer lists revoked tokens as active.

- **jwt-bearer: a subject-mapping store failure is a server error.** When
  the subject-mapping store could not be read, `auto_map` issued a token
  for the federated `<iss>:<sub>` instead of the mapped local user (so
  revoking that user's tokens missed it), and `strict` refused the grant as
  if no mapping existed. Both modes now answer `server_error` (500), and
  the failure is no longer audited as `jwt_bearer.denied`.

- **A Broker scope with no `upstream` mapping is checked against the
  user's grant.** The vend-time check against the user's upstream grant
  skipped such a scope, so a request for it reached the upstream even when
  the user never granted it. It now gets `consent_required`. An upstream
  that leaves `scope` out of its token response at connect now has the
  requested scopes recorded on the grant.

- **Introspection responses are no longer cacheable.** `POST
  /oauth/introspect` now sends `Cache-Control: no-store` and `Pragma:
  no-cache`.

- **Admin console script policy is hash-only.** The console's `script-src`
  allows its inline scripts by SHA-256 hash. The pattern that found them
  never matched, so every release so far served `script-src 'self'
  'unsafe-inline'`.

- **An audit event is no longer lost when the client disconnects, and the
  Admin API bounds a request's time.** The audit write used the request's
  context, so a client that closed its connection could keep the event,
  including a refusal of its own request, out of the table; it now ignores
  the caller's cancellation, bounded by five seconds. An Admin API request,
  body included, must arrive within 30 seconds, and an authenticated
  request that changes state runs for at most one minute on a context the
  client cannot cancel, so a change can no longer commit while its audit
  row is skipped.

- **Public clients' refresh tokens are bound to their DPoP key.** A refresh
  token obtained with a DPoP proof could be refreshed with no proof, getting
  a Bearer token, or with another key, so a stolen refresh token was usable
  without the client's key. A refresh token issued to a public client (no
  client secret) with a DPoP proof is now bound to that key, as RFC 9449
  section 5 requires: a refresh with no proof or another key's proof is
  refused with `invalid_dpop_proof`, without spending the token, and the
  rotated token stays bound. Confidential clients' refresh tokens are
  constrained by client authentication and are unchanged.

- **A rejected DPoP proof no longer ends the session on refresh.** The
  refresh token was spent before the proof was checked, so a refused proof
  (including the `use_dpop_nonce` challenge, which the client is meant to
  answer by retrying) made the correct retry look like reuse, and the whole
  token family was revoked. The proof is now checked first.

- **Self-exchange no longer moves a token to another resource without
  consent.** With `token_exchange.allow_self_exchange: true` (default
  `false`), a client could exchange a user's token for one resource for a
  token for another resource the user never consented to. A subject token
  bound to another resource now goes through the consent check.

- **The server's own Vault credentials can no longer be named as a Broker
  client secret.** `AUTHPLANE_VAULT_TOKEN`, `AUTHPLANE_VAULT_APPROLE_SECRET_ID`
  and the server's other Vault settings matched the `AUTHPLANE_VAULT_*`
  pattern for Broker `client_secret_ref`, so a holder of the admin key could
  have the server send its Vault token to a token endpoint of their choice.
  They are now refused.

- **One Admin API request can no longer exhaust the server's memory.** The
  client and token lists accepted any `limit` and sized memory from it, so a
  single request with a huge value ended the process. `limit` above 500 or a
  negative `offset` is now `400`.

- **Admin changes to cross-app access are audited.** Registering, changing
  or deleting a trusted identity provider, an XAA policy or a subject
  mapping, which decide who can get tokens through the JWT bearer grant,
  left no audit row, and neither did reactivating a client or re-enabling a
  user. They now record `xaa.idp_registered`, `xaa.idp_updated`,
  `xaa.idp_deleted`, `xaa.policy_created`, `xaa.policy_updated`,
  `xaa.policy_deleted`, `xaa.mapping_created`, `xaa.mapping_deleted`,
  `client.reactivated` and `user.enabled`.

### Changed

- **Built with Go 1.27.5.** Every Go module is at its latest release,
  including the SQLite driver 1.64.0, `golang.org/x/crypto` 0.61.0,
  `golang.org/x/net` 0.64.0, gRPC 1.85.1 and OpenTelemetry 1.48.0. The image
  runs on `gcr.io/distroless/static-debian13`, pinned by digest. The admin
  console builds with TypeScript 7 and Vite 8.4 (`npm audit` reports
  nothing), and the Go examples use the MCP Go SDK
  1.9.1. `modernc.org/libc` stays at v1.80.1, the version the SQLite driver
  requires. The TypeScript examples use the MCP TypeScript SDK 1.32.2, Express 5,
  zod 4.6.7 and fastmcp 4.30.16 on Node.js 26 images, and the Python DPoP example uses `cryptography`
  50, all clearing known advisories in the earlier pins.

- **Helm chart 0.4.5.** The Admin API port has its own Service,
  `<release>-admin`, which is always `ClusterIP`, so a `LoadBalancer` or
  `NodePort` `service.type` no longer publishes it. `oidc.include_groups_scope`
  defaults to `true`, as on the server (the scope is requested only when the
  provider lists it). New values: `terminationGracePeriodSeconds` and
  `waitImage`; pods run with the `RuntimeDefault` seccomp profile. The dev
  PostgreSQL subchart pulls from `bitnamilegacy`, because Bitnami removed the
  pinned image from `bitnami/postgresql`. Rendering fails when
  `config.server.address` or `config.admin.address` leaves port 9000 or 9001.
  The wait-for-postgres init container is skipped when only a DSN Secret is
  given.

### Fixed

- **A DCR mode change reaches every server.** `PATCH /admin/settings/dcr`
  changed the mode only on the server that handled it, so closing
  registration (`admin_only`) during an incident left it open on the other
  replicas until restarted, and `authserver admin dcr set` reached no
  running server. Every server with the admin API enabled now reads the
  persisted mode at most 5 seconds old; with none persisted, `dcr.mode`
  applies. A metadata-URL (CIMD) client whose document was still being
  fetched when registration closed is refused too.

- **`/oauth/revoke` answers 503, not 401 `invalid_client`, when the client
  store cannot be read.** An unknown client is still `invalid_client`.

- **A whitespace-only `scope` at `/oauth/authorize` is treated as
  omitted**, as on the token endpoint, instead of reaching a consent screen
  with nothing to approve.

- **Signing in from `/connect` returns to the connect flow.** A signed-out
  user was sent to `/login?next=`, which the login page ignores, so after
  signing in they did not come back. It now uses `redirect`.

- **Browser clients can read `DPoP-Nonce`.** Cross-origin responses now
  expose `DPoP-Nonce`, `WWW-Authenticate` and `Retry-After`, so a browser
  client can answer the DPoP nonce challenge.

- **Vault data encryption with AppRole works.**
  `data_encryption.vault_transit_encrypt.auth_method: approle`, which the
  Helm chart sets, was ignored and startup failed for want of a token. The
  server now logs in with the role and secret ids from the named variables.

- **The Helm chart passes the Vault credential for data encryption.**
  With `vault.dataEncryption.enabled`, the chart told the server which
  variables hold the Vault token or AppRole ids but never set them, so the
  server could not start. It now fills them from
  `vault.dataEncryption.existingSecret` (keys `vault-token`, or
  `vault-approle-role-id` and `vault-approle-secret-id`) or from inline dev
  values. The AppRole variable names now default to `VAULT_ENC_ROLE_ID` and
  `VAULT_ENC_SECRET_ID`. If you passed the credential through `extraEnv`,
  drop that entry when you set `existingSecret`. The Helm guide now creates
  its Secrets in the namespace it installs into.

- **A panic inside a database transaction no longer stalls the server.**
  The transaction was left open; on SQLite every later request then waited
  until a restart. It is now rolled back.

- **Refresh-token reuse revocation completes when the caller disconnects.**
  A replayer who dropped the connection right after presenting a spent
  refresh token could cancel the revocation of its family.

- **Documentation corrected.** Seven metrics that are registered but not
  recorded yet are marked as such. Among others: client credentials, DPoP and
  token exchange are on by default (several guides said off); every `xaa.*`
  key has an `AUTHPLANE_XAA_*` variable; `/metrics` is on the admin port;
  `authserver admin user delete` takes `--id`; XAA tokens carry an `act`
  claim; the OpenAPI files carry the release version. A stored metadata-URL
  (CIMD) client is not fetched again after registration; the compliance
  reference now says so and how to pick up a changed document.

- **Guides, references and examples checked again end to end.** Commands that
  failed as written now work: the Helm production values, the purge CronJob,
  the fronting and broker examples, `admin` CLI calls inside the example
  containers (which now pass `--config`), and the audit export dates. Wrong
  defaults are corrected (`max_chain_depth` 5, DPoP `proof_lifetime` 60s),
  and the 0.2.5 additions (Facebook sign-in, `oidc rebind`, the admin bind
  address, the new audit actions) are described where they apply. Example
  connector secret refs use `CONNECTOR_*` names, as 0.2.5 requires.

### Upgrade notes

The checks to do before rolling 0.2.5 out are in [Upgrading to 0.2.5](docs/guides/deploy/upgrading-to-0.2.5.md).

- **Building from source needs Go 1.27.5 or later** (`go.mod`).

- **Helm: the Admin API has its own Service.** Port-forwards and scrape
  configs that reach port 9001 through the main Service must use
  `svc/<release>-admin` (for example
  `kubectl port-forward svc/authplane-admin 9001:9001`). `adminIngress` and
  the ServiceMonitor move by themselves. If you rely on Helm OIDC sign-in
  without the `groups` scope, set `config.oidc.include_groups_scope: false`.

- **A blank `scope` behaves like an omitted one.** A jwt-bearer client that
  sent a whitespace-only `scope` and relied on getting the policy's scope
  list now gets the client and assertion scopes instead, and the request is
  refused with `403 access_denied` when no enabled policy's `scopes`
  covers those. Send an explicit `scope` within the policy, as for an
  omitted scope. Without an XAA policy, or with one that lists no `scopes`,
  a blank `scope` used to get a token with no scope and now gets the client
  and assertion scopes, as an omitted one does. Clients that send a real
  scope or omit it are unaffected.
- **The upstream is recorded on first start.** An upgraded server records
  its configured upstream on its first start with OIDC on. Change `oidc:` to
  another provider later only on a database without federated users, or see
  "Changing the upstream provider" in the OIDC federation guide.
- **A keyless dev admin port is on loopback.** If you run with a localhost
  issuer, no `admin.api_key` and the default `admin.address`, the admin port
  is now reachable only from the same machine. In a container or a pod that
  means only from inside it, so a published admin port stops answering. To
  reach it from elsewhere, set `admin.api_key` (recommended), or set
  `admin.address: "0.0.0.0:9001"`.

- **Sign-ins in flight during the upgrade fail once.** The sign-in state
  and its cookie changed (`__Host-authserver_oidc_state`, `Path=/`, when the
  session cookie is `Secure`); a sign-in started on an older server and
  finished on 0.2.5 fails once and can be retried. A `redirect` on
  `/oidc/start` longer than 944 bytes is now refused with `400`.

- **Broker grants without recorded scopes.** A Broker scope with no
  `upstream` mapping is now checked against the user's upstream grant. A
  grant made on an earlier version with a provider that left `scope` out of
  its token response has no scopes recorded, so a vend that asks for such a
  scope answers `consent_required` until the user connects again. New
  connects record the requested scopes.

- **DPoP-bound refresh for public clients.** A public client that gets its
  refresh token with a DPoP proof must sign every refresh with the same key;
  keep the key for as long as the refresh token. Refresh tokens issued
  before the upgrade, or without a proof, keep working as before. Turning
  `dpop.enabled` off later makes bound refresh tokens unusable; those
  clients sign in again.

- **Admin list limits.** `GET /admin/clients`, `/admin/tokens` and
  `/admin/users/{id}/tokens` refuse `limit` above 500 with `400`; page with
  `offset`.

- **Admin API time limits.** A request body must arrive within 30 seconds,
  and an idle keep-alive connection to the Admin API is closed after
  `admin.idle_timeout` (`AUTHPLANE_ADMIN_IDLE_TIMEOUT`, default 120
  seconds; before, it stayed open indefinitely). Behind a proxy that reuses
  idle connections longer, such as Envoy, Istio or a Google Cloud load
  balancer, raise it above the proxy's window.

- **A persisted DCR mode wins on admin-API servers.** On servers with the
  admin API enabled, a mode set through the admin API or `authserver admin
  dcr set` takes precedence over `dcr.mode` at all times, not only at
  startup; the server logs it at startup when the two differ. An unreadable
  settings store now refuses registrations. A change made with `authserver
  admin dcr set` is not audited; use the admin API for an audited change.

- **Force-logout and user deletion fail loudly.** A store failure while
  revoking a user's tokens now fails the command instead of logging a
  warning. A user deleted without `--force` also has their issuances and
  tracked access tokens revoked. The audit detail of `user.force_logout`
  and `user.deleted` adds `revoked=N issuances=N`; a forced delete that
  revoked the tokens but failed to delete the user is recorded as
  `user.force_logout` with `delete=failed`.

## [0.2.4] — 2026-11-17

Security release. It closes a denial of service in which one anonymous
request could hold a CPU core for tens of seconds through a crafted key in a
DPoP proof or a token, moves the server to Go 1.27.4, and brings every Go
module and the admin UI's npm packages to their latest versions. No new
config keys, schema migrations, metric names or audit actions;
`authplane_dpop_proofs_rejected_total` gains the `too_large` reason. Two
new fixed limits and the stricter key handling in go-jose can reject
requests or keys that 0.2.3 accepted; see Upgrade notes.

### Upgrade notes

- **Request headers are capped at 32 KiB** on the public (`:9000`) and
  admin (`:9001`) listeners, request line included. 0.2.3 allowed about
  1 MB. A larger request gets `431 Request Header Fields Too Large` with a
  plain-text body (not an OAuth JSON error). Up to about 68 KiB of headers,
  the rejection is logged as a warning (`request headers too large`, with
  the size and the names of the largest headers, never their values), marked
  on the request span and counted in `authserver_http_requests_total` with
  `http_status_code="431"` (alert `RequestHeadersTooLarge` in
  `deploy/observability/alerts.yaml`). Above that, Go's HTTP server refuses to read the headers at all and
  answers `431` itself, which AuthPlane cannot see; only the client and the
  proxy do. Typical requests use a few KB. Proxies that allow more than
  32 KiB (Envoy and Istio default to 60 KiB, cloud load balancers to about
  64 KB, Traefik and Caddy to 1 MB) pass such requests on to AuthPlane.
  Before upgrading, check the largest request headers your proxy sees for the
  AuthPlane hosts, mostly cookies shared on a parent domain. The limit has
  no config key. If clients hit it, trim the headers at the proxy or serve
  AuthPlane on its own host so parent-domain cookies are not sent (see
  Request size limits in the hardened deployment guide). Rolling back to
  0.2.3 also lifts it, but brings back the denial of service this release
  fixes.
- **DPoP proofs larger than 8 KiB are rejected** with `400
  invalid_dpop_proof` before they are parsed. A real proof is under 2.5 KB,
  including RS256 with a 4096-bit key and both `nonce` and `ath`. On every
  grant the rejection is counted in `authplane_dpop_proofs_rejected_total`
  with `reason="too_large"`. Proofs checked by AuthPlane's own protected
  endpoints (not the token endpoint) are not counted; they are logged at
  debug level.
- **RSA keys over 4096 bits are no longer accepted.** go-jose now refuses
  them anywhere: in JWS headers, and in the JWKS of trusted IdPs (jwt-bearer
  and ID-JAG) and OIDC login providers, fetched or set in config. AuthPlane
  skips such a key, logs a warning naming its `kid`, and keeps using the
  other keys of the set; a token signed with the skipped key fails as if
  the key were unknown. 0.2.3 used these keys. Before upgrading, list the
  affected keys with
  `curl -s <jwks_uri> | jq '.keys[] | select(.kty=="RSA" and (.n|length) > 683) | .kid'`
  (a 4096-bit modulus is 683 base64url characters), and check JWKS sets in
  config the same way. Keys in `x5c` certificate chains are not covered by
  this check.
- **jwt-bearer and ID-JAG assertions must be compact-serialized JWTs**, as
  RFC 7519 and RFC 7523 require. A JWS in JSON serialization was accepted
  before and now fails with `invalid_grant`.
- **Building from source needs Go 1.27.4 or later** (`go.mod`). 0.2.3
  needed Go 1.26.9. The Go examples need Go 1.26 or later.
- **The Go examples and `AGENTS.md` now pin the Go SDK v0.5.0**, which
  brings the MCP Go SDK 1.8.0. v0.5.0 renames two calls the examples use:
  `ProtectedResourceMetadataHandler()` is now `PRMHandler()`, and
  `ClientCredentials` takes an `authplane.ClientCredentialsInput` instead of
  scope and resource slices. v0.5.0 also no longer reads
  `AUTHPLANE_DEV_MODE`, and its default fetch settings refuse `http://`,
  localhost and private addresses. To reach a local `http://` issuer, pass
  `authplane.WithFetchSettings(authplane.DevModeFetchSettings())`; the
  examples do this only when `AUTHPLANE_DEV_MODE=1`. Resource servers built
  on the Go SDK v0.4.0 are exposed to the same go-jose flaw (see Security)
  through the bearer token and should upgrade too.
- **PostgreSQL driver (pgx 5.13):** a connection that closes in the middle
  of a response is no longer retried, so a database failover can surface a
  few more errors to clients; `require_auth` and `channel_binding=require`
  in the DSN are now enforced; client certificate files are re-read on
  every TLS connection and must stay readable. **SQLite driver:** a wait on
  a locked database now ends when the request is cancelled, instead of
  always waiting out the 5 s busy timeout.
- **HTTP telemetry labels changed** (see Fixed). Dashboards, alerts or
  samplers keyed on these values need updating: request spans are named
  `METHOD route-pattern` (for example `POST /oauth/token`), or by the
  method alone when no route matched, instead of method and raw path, and
  their `http.route` attribute holds the pattern; 404, 405 and 429
  responses are labelled `unmatched` in the HTTP metrics' `http_route` and
  the span's `http.route` instead of their path (the new in-process `431`
  is labelled the same way); non-standard methods are `_OTHER`. An inbound
  `X-Request-ID` over 128 bytes, or containing a space, `"` or `\`, is
  replaced by a generated ID, so it no longer matches the proxy's ID.

### Security

- **An anonymous caller could exhaust the server's CPU with one request
  (CVE-2026-116587).** go-jose v4.1.5 and earlier parse an RSA key embedded
  in a JWS header in full, including private-key validation, before checking
  anything else, and the cost grows steeply with the key size. With the
  defaults (open dynamic client registration, DPoP on), anyone could register
  a client and send a token request whose `DPoP` header carried such a key,
  or post such a token to `/oauth/revoke` or `/oauth/introspect`. A 44 KB
  proof or token cost about 30 seconds of CPU. go-jose is now v4.1.9, which
  caps RSA keys at 4096 bits, refuses private parameters in a header key and
  checks the algorithm first. The header and DPoP size limits add a bound
  that does not depend on the library, but only for input that arrives in
  request headers; tokens sent in a form body (revocation, introspection,
  token exchange, jwt-bearer assertions) are bounded by the 64 KB body
  limit and rely on the go-jose fix.
- **Built with Go 1.27.4**, closing CVE-2026-111943 in `crypto/x509`
  certificate-chain verification. It affects the server's outbound TLS
  connections (OIDC providers, IdP JWKS, Vault, client metadata documents)
  and needs an attacker on the network path.
- **`golang.org/x/net` v0.62.0**, closing CVE-2026-78661. The affected
  package (`x/net/html`) is not linked into the server; this clears the
  container image scan.
- **Admin UI dependencies updated**, closing the `npm audit` findings in its
  build toolchain (Vite and `launch-editor`).

### Changed

- Every Go module is at its latest release, including pgx 5.13.0, gRPC
  1.85.0, the SQLite driver 1.62.0, `golang.org/x/crypto` 0.59.0 and
  OpenTelemetry 1.47.0. The OpenTelemetry log SDK moves from 0.22 to its
  stable v1.47.0 release. `modernc.org/libc` stays at v1.80.1, the version
  the SQLite driver requires.

### Fixed

- The RFC compliance statement said `/oauth/revoke` always returns `200`.
  It also returns `503 temporarily_unavailable` when a store cannot look up
  or record the revocation, `401 invalid_client` and `400 invalid_request`.
- The jwt-bearer and token exchange grants did not count their DPoP proof
  checks in `authplane_dpop_proofs_validated_total` and
  `authplane_dpop_proofs_rejected_total`, so a replayed or invalid proof on
  those grants did not show in DPoP dashboards or alerts. They are now
  counted with the same `reason` values as the other grants, and
  `deploy/observability/alerts.yaml` gains `DPoPProofReplay`.
- Caller-controlled request fields no longer reach telemetry unbounded. A
  request no route matched (404, or refused before routing) is labelled
  `http_route="unmatched"` in `authserver_http_requests_total` and
  `authserver_http_request_duration_seconds` instead of carrying its raw
  path, so callers cannot create metric series at will; dashboards that
  grouped 404s by path see one series instead. A method outside the
  standard HTTP set is labelled `_OTHER` in metrics, spans and logs. Request
  spans are named by method and matched route (`POST /oauth/token`), or by
  the method alone when no route matched, instead of method and raw path,
  and their `http.route` attribute now holds the route pattern. A request
  whose handler panics now ends its span as an error and is counted as a
  `500`. An inbound `X-Request-ID` is adopted only when it is at most 128
  bytes of printable ASCII without spaces, `"` or `\`; otherwise the server
  generates one. The path and `User-Agent` in logs, and the path in the
  span's `http.url`, are cut to 256 bytes.
- A JWKS of a trusted IdP or OIDC login provider that held one key AuthPlane
  cannot use, such as a key type it does not support, failed as a whole, so
  every key of that issuer stopped working. AuthPlane now skips that key
  with a warning and uses the others, as RFC 7517 §5 recommends. A set with
  no usable key still fails.

## [0.2.3] — 2026-10-14

Security and signing-key patch release. No new config keys, schema
migrations, metrics or audit actions; two metrics and one audit action gain
new reason values, and the `token.revoked` detail changes format. Several
signing-key behaviours change: read the upgrade notes first if you run the
Helm chart with more than one replica, run `authserver admin key`, use the
keyfile store, or share one Vault between signing and data encryption.

### Upgrade notes

- **Helm chart 0.4.3** refuses to render, `helm upgrade` included, when the
  keyfile signing store would sit in a per-pod `emptyDir`
  (`persistence.enabled: false`) with `replicaCount > 1` or
  `autoscaling.enabled`: every pod had its own key, and tokens from one pod
  failed verification against another. Switch to `config.signing.key_store:
  postgres_key` (which also needs PostgreSQL storage, the chart default, and
  `config.data_encryption` configured) or Vault Transit
  (`vault.signing.enabled: true`), or run one replica with
  `persistence.enabled: true`. Each of these starts with a new signing key,
  so tokens issued before the change stop verifying.
- **`authserver admin key rotate` and `admin key list`** refuse to run
  unless they load a config file (`--config`) or
  `AUTHPLANE_SIGNING_KEY_STORE` / `AUTHPLANE_SIGNING_KEY_PATH` is set.
  Without one they used built-in defaults, which on the Helm chart, and for
  any server whose config file names another key store or path, is a key
  store the server never reads. On the Helm chart, pass `--config
  /etc/authplane/config.yaml`. A container started with no config file and
  no signing variables, like the README's `docker run … serve`, does use the
  defaults: there, run `docker exec -e AUTHPLANE_SIGNING_KEY_STORE=keyfile
  <container> /authserver admin key rotate`. Their first output line is now
  `key store: …`.
- **Vault Transit signing on the same Vault address and Transit mount as
  `vault_transit_encrypt` data encryption** now authenticates with its own
  `signing.vault_transit` token or AppRole, which it used to ignore. Check
  that this credential can read and sign with the signing key before
  upgrading: a wrong AppRole, or a Vault the AppRole login cannot reach,
  fails the boot; a token without access starts the server, and token
  requests and the JWKS endpoint then fail.
- **A Vault Transit signing key of a type that cannot sign
  `signing.algorithm`** (for example `ecdsa-p256` with `RS256`, or an RSA
  key with `ES256`) now stops the server at startup. If the key cannot be
  read within two seconds at boot, the server starts, and such a key then
  fails every token request and JWKS fetch. A symmetric Transit key is not
  caught at startup; signing with it fails, as before. A mismatched key
  never produced a token that verified.
- **The keyfile store adds a lock file,** `<key dir>/.lock`, taken on every
  read and write on Unix systems; it coordinates processes on one host. Keys
  in a directory the server cannot write, such as a read-only mount, are
  still served; rotating there fails with an error. A current key that
  cannot be used (wrong type for its algorithm, a missing companion file, a
  PEM that does not parse) still fails every token request, but is no longer
  published in the JWKS (a type mismatch was) or takes the JWKS down (a
  missing file or bad PEM did): the previous key stays published.
  `authserver admin key list` reports such a key: it labels the remaining
  key `previous` and exits with an error naming the fix, `authserver admin
  key rotate`, which replaces the key and keeps the previous one; it warns
  about an unusable previous key.
- **The JWKS endpoint and `admin key list` no longer create a signing key.**
  The server creates one at startup, waiting up to ten seconds for the key
  store, or on the first token request if the key store is unreachable then.
  Until a key exists, `/.well-known/jwks.json` returns an empty key set and
  `admin key list` prints `no signing keys found`.
- **`/oauth/revoke` answers `503 temporarily_unavailable`** with
  `Retry-After` when the server cannot look up or record a revocation; it
  used to answer `200`, in some cases for a token that stayed valid. Clients
  should retry. Access tokens that 0.2.2 accepted at `/oauth/revoke` without
  revoking (see Security) stay valid until they expire.
- **Token exchange:** a token this server mints by exchange now expires no
  later than its subject token, so `expires_in` can be shorter than the
  configured lifetime (a Broker resource still returns the upstream
  provider's own token). A subject token with less than a second left,
  including one past its `exp` but still inside the verifier's 30-second
  clock-skew allowance, is refused with `invalid_grant`.
- **Metrics and audit** (update alerts and queries that match on these
  values):
  - `authserver_tokens_revoked_total` and the `token.revoked` audit event
    count a token once, on the call that first revokes it; repeated revokes,
    and revokes that change nothing, no longer count. The metric gains the
    reason `explicit_access` for an access token that has no machine-token
    row, and `explicit_machine` now means the call revoked that row.
  - The `token.revoked` detail for an access token is now `access_token
    jti=… revoked_in=…` (was `machine_token jti=…`).
  - `token.exchange_denied` and `authplane_token_exchange_denied_total` gain
    the reasons `actor_token_revoked` and `subject_token_expired`. A
    revocation lookup that fails is no longer recorded as
    `subject_token_revoked`; the exchange fails as a server error.
- An issuer URL with userinfo, such as
  `https://localhost:@auth.example.com`, is no longer treated as localhost,
  so the production config checks apply and can fail the boot.
- Building from source needs Go 1.26.9 or later.

### Security

- `/oauth/revoke` answered `200` for access tokens from the
  authorization-code and refresh grants and from token exchange to a
  registered resource, and wrote a `token.revoked` audit event for them, but
  did not revoke them: they stayed active at introspection and as a
  token-exchange `subject_token`. A `token.revoked` event for such a token
  in a 0.2.2 audit log does not mean it was revoked. An access token revoked
  by the client it was issued to is now revoked until it expires.
- `/oauth/revoke` also answered `200` when it failed to revoke a
  refresh-token family, to denylist that family's access tokens, or to mark
  a machine token revoked, telling the client a token was revoked while it
  stayed valid. It now answers `503` (see Upgrade notes).
- Token exchange accepted a revoked `subject_token` issued by the jwt-bearer
  grant or by a token exchange without `resource`, and never checked the
  `actor_token` for revocation. Both are now refused, and a failed
  machine-token or denylist lookup refuses the exchange instead of allowing
  it.
- A token from a token exchange was valid for the full configured lifetime,
  so exchanging the newest token in a chain extended access indefinitely.
  Its expiry is now capped at the subject token's (a Broker resource still
  returns the upstream provider's own token).
- `/connect/{provider}` accepted a `resource` belonging to another provider,
  so a link could send a signed-in user to one provider with another
  resource's scopes, overwrite their stored grant for that provider, and
  redirect them to the other resource's return URL. The request now fails
  with `invalid_target`, and the callback checks again before exchanging the
  code.
- `authserver purge` deleted revocation records as soon as a token's `exp`
  passed, while the verifier still accepts the token for 30 seconds of clock
  skew; in that window a revoked token introspected active and could be
  exchanged. The records are now kept until the token can no longer verify.
- Introspection ignored a failed read of the machine-token store, so a
  revoked token could introspect active while the store was failing. It now
  answers `active: false`.
- Built with Go 1.26.9 and `golang.org/x/net` v0.60.0, closing eleven
  advisories reachable from the server: GO-2026-6599 and GO-2026-6600
  (`html/template`); GO-2026-6603, GO-2026-6605, GO-2026-6610, GO-2026-6611,
  GO-2026-6612, GO-2026-6613 and GO-2026-6617 (`net/http` and
  `golang.org/x/net`); GO-2026-6607 (`crypto/tls`); GO-2026-6608
  (`net/textproto` and `mime/multipart`).

### Fixed

- **Signing keys are published when they change.** A key rotated outside the
  running server (by `authserver admin key rotate`, in Vault, or on a
  replica whose change notification was missed) could stay unpublished while
  the server signed with it, so its tokens failed verification. On
  `postgres_key` this lasted until a restart, a SIGHUP or the next
  key-change notification; on keyfile and Vault Transit, once the server had
  created the first key, rotated through the admin API or reloaded on
  SIGHUP, until the next restart or SIGHUP. The server now reloads its JWKS
  before signing with a key it has not published, and every other server
  picks the change up within 60 seconds (with `postgres_key`, as soon as its
  notification arrives, and again whenever its listener reconnects). SIGHUP
  also refreshes the cached `postgres_key` signing key. The JWKS response is
  still served with `Cache-Control: max-age=3600`, so a verifier that
  honours it can keep an older key set for up to an hour.
- **The server signs with the key the store holds.** On Vault Transit, when
  the server created the Transit key itself, the request that created it was
  signed with a locally generated key no JWKS carried, and a rotation
  reported a key ID that did not exist. Several requests arriving before the
  first key existed could each create one, which on Vault Transit rotated
  the new key at once and on PostgreSQL demoted another replica's new key.
  The server now reads the key back from the store after every write, and
  creates a first key only when none exists.
- **Keyfile writes are atomic and coordinated.** A rotation could be read
  half-written by a concurrent token request or JWKS fetch, interleave with
  `authserver admin key rotate` in the same container, or leave no current
  key after a crash. Key files are now written atomically, in an order that
  never leaves the current key missing, under a lock shared with the CLI on
  the same host. A crash during a rotation that changes `signing.algorithm`
  can still leave a current key that fails to load; the previous key stays
  published, and the next rotation replaces it. An unusable current or
  previous key file no longer makes every JWKS request fail: the usable key
  is still published.
- **RS256 tokens signed with Vault Transit verify.** Vault signed them with
  RSA-PSS while the token and the JWKS said RS256. ES256, the default, was
  not affected.
- **A `postgres_key` rotation keeps the key that was signing.** With replica
  clocks out of step, or two overlapping rotations, a rotation could delete
  the key that signed every outstanding token.
- **Helm chart:** the install notes warn when a single pod keeps its keyfile
  signing key in an `emptyDir` (a new key, and invalid earlier tokens, on
  every restart) and when keyfile runs on a persistent volume with more than
  one replica.
- **Signing-key documentation** describes what the server does: exactly one
  previous key is kept until the next rotation, so a leaked key needs two
  rotations (or, on Vault Transit, one rotation and
  `min_decryption_version`); the JWKS cache header; that only `POST
  /admin/keys/rotate` writes a `key.rotated` audit event; which Vault
  capabilities creating and rotating the Transit key need; and that
  `signing.postgres_key.encryption_key_env` is not used. The configuration
  and systemd guide examples that defined `server:` twice, and the audit-log
  `jq` examples, are fixed.

## [0.2.2] — 2026-10-03

Security patch release. No new config keys, metrics or audit actions.
Read the upgrade notes first: one step applies to fronting links, and
three schema migrations run automatically.

### Upgrade notes

- **Fronting links:** add your gateway's `client_id` to the source
  resource's runtime clients before upgrading
  (`authserver admin resource runtime-client add --slug <source>
  --client-id <gateway>`). Until then its exchanges are refused with
  `access_denied`.
- **Migration 014** makes `users.email` nullable (on SQLite it rebuilds
  the `users` table, keeping every row). Once applied, do not start an
  older binary against the database without first running
  `014_user_email_nullable.down.sql`, which works only while at most one
  user has no email.
- **Migration 015** allows one account per federated identity. It refuses
  to apply if two federated accounts already share a provider subject;
  the migration file has the query that finds them.
- **Migration 016** adds `refresh_token` to every client stored with
  `grant_types` exactly `["authorization_code"]`, so existing clients keep
  refresh (see Security).

### Security

- Any client holding the token-exchange grant, including one registered
  through open dynamic registration, could exchange through a fronting
  link and reach the target as the gateway. Only the gateway may now:
  a client listed in the source resource's `policy.runtime.client_ids`,
  or in the target's `policy.exchange.allowed_client_ids` (see Upgrade
  notes).
- Token exchange through a fronting link with no `scope` parameter skipped
  the link's scope check. A caller whose token lacked the mapped source
  scope was issued a token for the target with no `scope` claim, or, on a
  broker target, the user's stored upstream token. When `scope` is omitted
  the server now derives it from the subject token's scopes through the
  link, and refuses the exchange when none map. Both fronting-link issues
  affect 0.1.0 through 0.2.1 when token exchange is enabled (the default
  from 0.2.0).
- A direct token exchange with no `scope` returned the user's full
  upstream credential on a broker resource, and a token with an empty
  scope on a Mint resource. The scope now defaults to what the exchange is
  authorized for (on a broker, what the agent is consented for), and the
  exchange is refused when that is empty.
- `client_credentials` with a `resource` issued scopes the resource never
  declared, and a client with no scopes (for example one registered
  through open dynamic registration) could get a token for any resource
  by omitting `scope`. Scopes are now limited to the client's scopes the
  resource declares; nothing left → `invalid_scope`. An unknown
  `resource` returns `invalid_target`.
- XAA (jwt-bearer) kept issuing tokens for a mapped local user after the
  user was disabled or deleted, and those tokens stayed active at
  introspection. Both are now refused. A subject mapping must name an
  existing user.
- Token exchange accepted subject and actor tokens of disabled users and
  suspended clients, which introspection already reports inactive. Those
  are now refused with `invalid_grant`.
- A jwt-bearer client with no scope ceiling, such as one registered
  through open dynamic registration, received the XAA policy's maximum
  scopes. It is now refused with `invalid_scope`.
- Refresh tokens were issued to clients not registered for the
  `refresh_token` grant. They are now issued and honored only for
  clients that have it. Registrations that omit `grant_types` default to
  `authorization_code` and `refresh_token`.
- A config value written as `${VAR}` that no environment variable
  overrides now fails at startup instead of being used literally. The
  Docker quickstart showed one for `admin.api_key` without passing the
  variable; if you copied it, rotate the key and pass it as
  `AUTHPLANE_ADMIN_API_KEY`.
- A few log lines, one span attribute and three audit records that
  included the user's email address no longer do. `user_id` identifies
  the record instead.
- Container image base layers are pinned by digest.

### Changed

- Tokens minted through a fronting link name the agent at `act.act.sub`
  (previously the gateway, when gateway and agent are different
  clients), and they introspect as active to the target resource's
  runtime clients (previously inactive to everyone).
- Audit rows for fronted exchanges record the calling client in
  `client_id` and `actor_client`; the source resource stays in
  `via_link`.
- Examples and `AGENTS.md` pin the current SDKs: TypeScript and Python
  0.5.0, Go v0.4.0.

### Fixed

- Federated sign-in works for users whose identity provider sends no
  email; previously only the first such user could sign in. A first
  sign-in whose email belongs to another account gets a 409 page that
  explains why. Two simultaneous first sign-ins no longer create two
  accounts. Server-side failures on the callback return 500, not 401.
- Audit events raised inside an HTTP request carry the caller's IP.
- Traces: a 5xx response marks the server span as an error; Vault Transit
  signing joins the request trace; upstream broker, CIMD dispatch and IdP
  discovery calls get spans and log a WARN on failure.
- Dashboards: three Operations panels queried renamed or nonexistent
  metrics; every exported instrument is charted; Prometheus alert rules
  ship in `deploy/observability/alerts.yaml`.
- Audit catalog: `token.issue_denied`, `token.refresh_denied`,
  `admin.ui.login`, `key.rotated` and `dcr.mode_updated` documented;
  `GET /admin/audit` query filters documented.
- Deploy guides: the Vault alert string is `vault token renewal failed`;
  the admin port default is `:9001`; `AUTHPLANE_DPOP_PURGE_INTERVAL` is
  removed from the compose files (nothing reads it); rate limiting behind
  a reverse proxy is explained (the limiter keys on the peer address, so
  every client behind one proxy shares a bucket).
- Topology pages: the broker-mcp flow now shows how an agent reaches a
  broker resource (consent at its own Mint resource, then token exchange;
  a broker resource is never the target of `/authorize`); the
  gateway-mint request names target-side scopes; the
  `fronting_link_missing` error links to a page that exists.
- Reference docs: rows for `invalid_client_metadata`,
  `invalid_redirect_uri` and `invalid_target`; HTTP metric labels named
  correctly.
- CLI help: `admin fronting` and `admin resource runtime-client` describe
  the gateway rule; `admin resource create --description`, which was
  never stored, is hidden and warns when used.

## [0.2.1] — 2026-09-21

Post-launch fixes. One additive schema change.

### Security

- Revoking a consent grant (`DELETE /admin/grants/consent/{id}`) now
  revokes every token issued because of it: the client's access token,
  every token exchanged from it, and the client's refresh families for the
  resource. Introspection reports them inactive and they are refused as a
  `subject_token`. An authorization code issued before the revoke can still
  be redeemed within its 10-minute life; the next minor closes that.
  Resource servers that verify JWTs locally see nothing until `exp`.
- `DELETE /admin/issuances/{id}` now takes effect at introspection.
- The per-client scope ceiling (`client.Scope`) is enforced on
  `authorization_code` and `refresh_token`, not only on the machine grants.
  A client whose ceiling is narrower than what it requests now gets
  `invalid_scope`. Check any client that has both a `scope` and
  `authorization_code` before upgrading.
- New config `oauth.default_client_scope`
  (`AUTHPLANE_OAUTH_DEFAULT_CLIENT_SCOPE`): the ceiling assigned to clients
  created through dynamic registration or CIMD whose grants keep a user in
  the loop. Applies to new registrations only.

### Deprecated

- Clients with no scope ceiling will be refused at `/oauth/authorize` and
  on `refresh_token` from v0.3.0. Set `oauth.default_client_scope` or use
  `dcr.mode: admin_only` and grant scopes per client. The server logs a
  startup warning while it is unset.

### Fixed

- `agent_id` is emitted on `authorization_code` and `refresh_token` access
  tokens for agent clients, as it already was on the other grants.
  Delegated agent tokens now log one `attached agent_id claim` line (with
  `chain_length`) instead of two; anything keyed on
  `attached agent_chain claim` goes quiet.
- `GET /admin/clients`, `GET /admin/clients/{id}` and the `PATCH` response
  include `scope`, `agent` and `agent_description`, always present.
- `GET /admin/issuances` and `GET /admin/issuances/{id}` include
  `consent_client_id` and `parent_jti`.
- Docs: agent identity identifies the issuing client; it does not vouch
  for it. The token exchange guide describes what revocation reaches.
- Conformance register: AP-EXT-005 (consent revocation reaches derived
  tokens) and AP-EXT-006 (scope ceiling on the interactive grants).

### Schema

- Migration 013 adds `issuances.consent_client_id`, `issuances.parent_jti`
  and an index on `parent_jti`. It is numbered past the range the next
  minor reserves; the migration runner now applies every embedded version
  not yet recorded, so upgrades in either order apply cleanly.

## [0.2.0] — 2026-09-14

MCP Authorization **2026-07-28** release, built with Go 1.26.6. Every gap
between authserver and the current revision of the specification is closed,
and the spec-surface features now ship enabled. A wire-level conformance
journey gates every change.

> **Contains breaking changes.** Three bite a deployment that changes no
> configuration: the spec-surface features are on, a cross-client token
> exchange needs an operator allowlist entry, and an origin-only CIMD
> `client_id` is refused. Read the next section first.

### Breaking changes

- **DPoP, client credentials, token exchange and XAA are enabled by default.**
  `dpop.enabled`, `client_credentials.enabled`, `token_exchange.enabled` and
  `xaa.enabled` now default to `true`; a stock deployment previously
  advertised only `authorization_code` and `refresh_token`. The discovery
  document grows accordingly. DPoP `enabled` means *supported*, not required —
  a client sending no proof still gets a bearer token. Grants remain gated by
  client registration, so enabling one widens what a client *may* register
  for; it grants nothing retroactively. XAA validates nothing until a trusted
  IdP is registered. The Helm chart (0.4.0) follows suit.
  **Action:** set any of the four to `false` (or the matching
  `AUTHPLANE_*_ENABLED`) to keep the previous posture.

- **A cross-client token exchange needs an operator allowlist entry.** A
  client presenting a token minted for a *different* client — the common
  shape is an MCP server exchanging a user's web-app or agent token for a
  Mint resource token — must be named on the target Resource, in
  `policy.exchange.allowed_client_ids` or `policy.runtime.client_ids`.
  Otherwise the exchange is refused with `access_denied` (not
  `consent_required`; re-prompting the user would not fix it). Previously an
  empty allowlist meant "any client may act", so any client holding another
  client's token could spend that client's consent. Unaffected: a client
  exchanging a token issued to itself, fronted exchanges, Broker resources,
  and an MCP server exchanging for its *own* resource where it is already in
  `runtime.client_ids`.
  **Action:** for each MCP server that exchanges for a downstream resource it
  does not act as:
  ```
  PATCH /admin/resources/{id}
  {"policy": {"exchange": {"allowed_client_ids": ["<exchanging-client-id>"]}}}
  ```

- **A CIMD `client_id` URL must use `https` and carry a path component.**
  Per the 2026-07-28 client-registration rules. An origin-only identifier
  (`https://example.com`) collapses every client on that domain into one
  identity and one consent record, so it is refused at `/oauth/authorize`
  with `invalid_client`; dot-segments and empty segments do not count as a
  path. Those identifiers were never spec-legal.
  **Action:** re-register affected clients against a metadata URL with a path.

- **`cimd.require_https: false` is only accepted with a localhost issuer.**
  The server refuses to boot otherwise: a metadata document served over
  plaintext decides a client's identity and redirect URIs and is modifiable in
  transit. Both shipped configs already use a localhost issuer.

- **`cimd.require_https` no longer governs SSRF address filtering;
  `cimd.allow_private_addresses` does.** Turning HTTPS enforcement off for
  local development previously also, and silently, removed dial-time address
  filtering, so a DNS name resolving to a private or cloud-metadata address
  was fetched unchecked. The two controls are now independent; both default
  to their protective setting, and the new key is likewise refused off a
  localhost issuer.
  **Action:** if you run `require_https: false` and serve CIMD documents from
  loopback, a container network or a LAN address (the shape of the demo
  config), add `cimd.allow_private_addresses: true`.

- **`resource` at the token endpoint is enforced.** On the authorization-code
  and refresh paths it was read and dropped; the audience came from the
  session, so a client naming a different resource got a token for the one
  it authorized, with a 200. A `resource` that is not one the grant covers is
  now refused with `invalid_target` (RFC 8707 §2.2), before the code or
  refresh token is consumed. Omitting it is unchanged. The likeliest way to
  hit this is a spelling difference: resource URIs match exactly and a
  trailing slash counts.

- **Go API (embedders only):** `Fetcher.SetAllowLoopback` is removed — the
  address policy rides on the per-request `CIMDFetchConfig`;
  `ssrf.NewSafeTransport` is variadic; `AccessTokenClaims.MayAct` is removed;
  `api/public.NewServer` panics when the authorize or consent handlers are
  wired without an `IssuerProvider`.

### Upgrading from 0.1.2

- Config and database from 0.1.2 work unchanged apart from the above.
  Migration `004` applies on first start — additive (a nullable
  `application_type` column on `clients`; existing rows stay NULL and read
  as `web`).
- Decide the posture for the four now-on features before upgrading.
- Authorize each MCP server that exchanges for a downstream resource (see
  above). An MCP server exchanging for its own resource needs nothing.
- If any client uses an origin-only CIMD `client_id`, re-register it first.

### Security

- **The consent screen shows where an approval will be sent, and warns when
  that is the user's own machine.** The client name is self-declared; the
  redirect URI is the one thing on the screen the server has verified. The
  destination host is rendered in its own block above Deny/Allow; a loopback
  destination is marked, with a warning that any program on the machine can
  ask for this. Parsed from the URI, so a userinfo decoy
  (`https://good.example.com@evil.example/cb`) displays `evil.example`.
- **The CIMD fetch path is bounded.** `GET /oauth/authorize` needs no session
  and a URL-shaped `client_id` is fetched, so an unauthenticated caller could
  drive outbound traffic at will. Failed fetches are negatively cached,
  concurrent fetches of one document collapse into one, total outbound
  concurrency is capped, and the document cache is bounded in entries.
- **The DPoP nonce middleware no longer issues a nonce — a durable insert —
  for every `/oauth/token` request.** Only a request presenting a `DPoP`
  header gets one. Reachable now that DPoP is on by default.
- **Dependency updates.** `google.golang.org/grpc` v1.83.2 (CVE-2026-84445);
  `go-jose/v4` v4.1.5 — verification key chosen per signature, `alg` checked
  against the key's curve, malformed Ed25519 JWKs and out-of-range
  `NumericDate` rejected, on the paths a trusted-IdP JWKS reaches;
  `golang.org/x/crypto` v0.57.0 (CVE-2026-56855, CVE-2026-78662).
- The `dcr.mode: open` boot warning now reports the *effective* mode, so a
  mode persisted through the admin API cannot leave it silent.
- `AUTHPLANE_XAA_SUBJECT_MODE` is validated at boot; a typo no longer
  silently downgrades `strict` to `auto_map`.

### Added

- **The AS serves OAuth 2.0 Protected Resource Metadata (RFC 9728)** for
  every registered Resource, at `GET /.well-known/oauth-protected-resource`
  and `/.well-known/oauth-protected-resource/{ref}` — `ref` being the §3.1
  path suffix of the Resource URI or its slug. A resource server that cannot
  host well-known paths itself still has a conformant document to point its
  `WWW-Authenticate: resource_metadata` at. A Resource with no URI is 404, not
  a document with an empty `resource`.
- **RFC 9207 `iss` on every authorization response**, success and error
  alike, and `authorization_response_iss_parameter_supported: true` in
  discovery — emitted unconditionally, because a client keys its strict
  rejection on it and "absent" differs from "false". The value is written
  verbatim; clients compare it byte for byte.
- **`authorization_grant_profiles_supported`** in discovery, listing
  `urn:ietf:params:oauth:grant-profile:id-jag` — the field the stable MCP
  Enterprise-Managed Authorization extension tells clients to check. This
  server previously advertised the capability only under a pre-standard flag
  no conformant client reads.
- **`POST /oauth/register` accepts and persists `application_type`** (`web`
  or `native`). MCP clients are required to send it; a client that omits it
  is defaulted to `web` and told so in the response, which under OIDC refuses
  the loopback redirect URIs native clients need.
- **`xaa.*` is configurable from the environment**: `AUTHPLANE_XAA_ENABLED`,
  `_TOKEN_EXPIRY`, `_MAX_ASSERTION_AGE`, `_REQUIRE_RESOURCE`,
  `_SUBJECT_MODE`, `_JWKS_CACHE_TTL`.
- **`cimd.allow_private_addresses`** (default `false`,
  `AUTHPLANE_CIMD_ALLOW_PRIVATE_ADDRESSES`) — see Breaking changes.

### Changed

- **CIMD documents are cached according to their own HTTP cache headers**
  (`Cache-Control`, `Expires`), bounded above by `cimd.cache_ttl` and below by
  a short floor; `no-store` is honoured. `cimd.cache_ttl` is now a ceiling
  rather than a fixed lifetime.
- **The server warns at boot when `dcr.mode` is `open`.** The 2026-07-28
  specification deprecates DCR in favour of CIMD, which needs no registration
  endpoint and is on by default, so most deployments no longer need open DCR.
  It stays the default only because client-side CIMD support is still
  arriving.

### Deprecated

- **`identity_assertion_supported`** in AS metadata — still emitted this
  release; removed in v0.3.0. Read `authorization_grant_profiles_supported`.
- **Dynamic Client Registration as the primary registration path**, per the
  specification. Still supported; set `dcr.mode: admin_only` or
  `approved_redirects` once your clients register via CIMD.

### Removed

- **`may_act`.** Its writer was removed long ago; the reader, claim field and
  documentation were unreachable leftovers. Operator impact: none — a
  cross-client exchange with no `resource` was already impossible and fails
  at the same point with the same `access_denied`.

### Fixed

- `GET /.well-known/oauth-protected-resource/{ref}` answered 500 on a `ref`
  that was not valid UTF-8; it is 404 now.
- The consent `POST` resolved the issuer after minting the authorization
  code, so an issuer failure orphaned the code and persisted the grant.
- The compliance statement declared a `require_scope` deviation that was not
  one, citing a record that did not exist.
- The generated config reference documented zeros for every `xaa.*` default.

## [0.1.2] — 2026-08-31

Security and hardening release, built with Go 1.26.6.

> **Contains breaking changes despite the patch version.** Three bite a
> deployment that changes no configuration: introspection, account lockout,
> and the `POST /login` throttle response. Read the next section first.

### Breaking changes

- **`POST /oauth/introspect` now checks who is asking.** Previously any client
  could introspect any token. The caller must now have issued the token, or be
  a resource server authorized to act as the Resource in the token's `aud`;
  anyone else gets `{"active": false}`. Public (secret-less) clients can no
  longer introspect, and suspended clients are refused on introspect and
  revoke.
  **Action:** authorize each resource server that introspects, before upgrading:
  ```bash
  authserver admin resource runtime-client add --client-id <rs-client-id> --slug <resource-slug>
  ```
  Otherwise it sees every token inactive and rejects every request, on the
  first call. Clients introspecting their own machine tokens are unaffected.

- **`rate_limit.enabled: false` no longer disables account lockout.** The
  lockout's own switch is `rate_limit.auth_fail_max`. A deployment running
  `enabled: false` **will start locking accounts**.
  **Action:** set `auth_fail_max: 0` to keep the old behaviour.

- **`rate_limit.requests_per_second` and `burst` must be > 0** when
  `rate_limit.enabled` is true; the server now refuses to start otherwise.
  Zero never disabled the limiter, it bricked it. Use `enabled: false` to turn
  throughput limiting off.

- **`rate_limit.auth_lockout` and `auth_fail_window` must be > 0.** The server
  refuses to start on `0s`. Only a config explicitly setting one to `0s` is
  affected.

- **A locked-out `POST /login` answers `429 text/html`,** re-rendering the form,
  instead of `application/problem+json` with `error: slow_down`. `Retry-After`
  now carries the real remaining lockout. Scripts keying off the old JSON body
  on `/login` must use the status code. Other public routes are unchanged.

- **`xaa.require_resource` is now enforced.** It was previously parsed and
  documented but never read. With it `true`, a jwt-bearer exchange naming no
  resource is refused with `invalid_target`. Default remains `false`.

- **`GET /admin/audit` is now bounded.** Without `since` it returns the last 24
  hours (was: all history); `since` beyond 30 days, `limit` > 1000 and `offset`
  > 100000 are rejected with `400`, as are malformed values that were
  previously ignored. Both lookback bounds are configurable — see Added.

- **Helm liveness and readiness probes moved to the new `GET /livez`,** so a
  database outage no longer withdraws the pod and takes down the JWKS endpoint
  resource servers need to validate tokens. `/health` and `/ready` are
  unchanged. **Action:** if you run your own manifests, move both probes.

- **Go API (embedders only):** `admin.NewServer` returns `(*Server, error)`;
  `output.SecretStore` → `output.SecretEncoder` and `SecretResolver.Resolve`
  takes a `SecretSource`; the auth-failure lockout moved from
  `shared.RateLimiter` to the new `shared.AuthLockout`.

### Upgrading from 0.1.1

- Config and database from 0.1.1 work unchanged apart from the above.
  Migrations `002` and `003` apply on first start — both additive (nullable
  columns on `broker_providers` and `token_families`; existing rows stay NULL
  and nothing backfills them). Provider rows written by 0.1.x still read,
  including the legacy `client_secret_env` / `sa_key_env` spellings.
- Review `rate_limit` before upgrading: an explicit `enabled: false`, or a `0`
  in `requests_per_second`, `burst`, `auth_lockout` or `auth_fail_window`, now
  behaves differently or refuses to boot.
- Authorize any introspecting resource server (see above).

### Security

- **Go 1.26.6**, closing seven reachable standard-library advisories:
  GO-2026-6218 (`net/url`), GO-2026-6091 (`html/template`), GO-2026-6090
  (`crypto/tls`), GO-2026-6089 and GO-2026-5026 (`net/http`), GO-2026-6088
  (`encoding/xml`), GO-2026-5972 (`encoding/asn1`).
- IdP JWKS fetching now goes through the shared SSRF guard, enforced repo-wide
  by a build gate.
- Login CSRF token is bound to a pre-session nonce instead of a constant.
- Disabling a user now ends their browser session and blocks pending
  authorization.
- Failed logins no longer reveal which addresses have accounts.
- `oidc.show_local_login: false` now actually disables local password login.
- Tokens issued from a replayed authorization code are revoked.
- A missing `exp` or `iat` is rejected at access-token verification.
- Failed introspection is audited as `token.introspect_denied`.
- Vault Transit follows at most one redirect and refuses https→http.

### Added

- **`rate_limit.max_tracked_identities`** (default `250000`) bounds the account
  lockout's tracking map; at the bound it evicts unlocked entries rather than
  refusing new identities, so a flood cannot leave an untouched account
  unprotected. Values below `10000` are rejected at startup.
- **`admin.audit_default_lookback`** (default 24h) and **`admin.audit_max_lookback`**
  (default 720h) set the audit feed's bounds. Unset reproduces the built-in
  defaults exactly; an unparseable value fails the boot rather than reverting.
- **`oauth.state_max_age`** (default 10m) bounds the OIDC state cookie lifetime
  and callback freshness window.
- **`GET /livez`** — liveness that touches no dependency.
- **Encrypted upstream-provider secrets** via new `broker_providers.enc_secret_data`
  / `enc_secret_backend` columns. Providers using an env reference are
  unaffected. Note: with an encryptor configured, an inline secret is *moved*
  into the new column — re-supply secrets if you roll back.
- **Extensibility seams** for downstream distributions (middleware chain,
  admin auth and routes, per-request URL building). Default behaviour unchanged.
- **Signed releases** — cosign (keyless) signatures and syft SBOMs. See
  [verifying-releases.md](docs/guides/deploy/verifying-releases.md) for how to
  check a download or image against the workflow that built it.
- **The Helm chart is published to `oci://ghcr.io/authplane/charts`** by the
  release workflow. The Helm guide has always named that location; nothing
  pushed to it until now. The chart carries its own version, so a release that
  does not touch `charts/` republishes nothing.

### Changed

- Upstream-provider secret references are restricted to env names prefixed
  `CONNECTOR_` or `AUTHPLANE_VAULT_`. References carried over from
  `oidc.client_secret_env` are exempt.
- OpenTelemetry resource attributes use semconv 1.43.0; attribute names
  unchanged.

### Deprecated

- **`oidc.client_secret_env` → `oidc.client_secret_ref`** (and
  `AUTHPLANE_BROKER_PROVIDER_CLIENT_SECRET_ENV` → `..._REF`). Old spellings are
  still honoured, keep their 0.1.x precedence, and warn at startup.
- **`api/shared.NewJWTMiddleware`** — applies neither audience isolation nor
  DPoP replay protection.

## [0.1.1] — 2026-08-11

Security maintenance release — Go toolchain and dependency updates only, no
functional or wire-shape changes.

### Security

- Build with Go 1.26.5, picking up the crypto/tls Encrypted Client Hello
  privacy fix (GO-2026-5856), net/textproto error-escaping fix
  (GO-2026-5039), and crypto/x509 hostname-parsing fix (GO-2026-5037).
- `github.com/jackc/pgx/v5` v5.9.1 → v5.10.0 — fixes SQL injection via
  placeholder confusion with dollar-quoted string literals (GO-2026-5004).
- `google.golang.org/grpc` v1.80.0 → v1.83.0 — fixes HTTP/2 transport
  server and xDS RBAC vulnerabilities (GO-2026-6061).
- `golang.org/x/text` v0.35.0 → v0.40.0 — fixes infinite loop on invalid
  input (GO-2026-5970).
- OpenTelemetry modules v1.43.0 → v1.45.0 — restores the baggage-parsing
  raw-header length cap (GO-2026-5158).

### Changed

- OpenTelemetry resource attributes now use semantic-conventions schema
  1.43.0 (previously 1.40.0). Telemetry attribute names are unchanged.
- Helm chart 0.2.1: default image tag (`appVersion`) now 0.1.1 — a default
  install previously deployed the stale `0.1.0-rc1` image.

## [0.1.0] — 2026-06-10

Initial public release of the Authplane Authorization Server: a self-hosted
OAuth 2.1 authorization server implementing the MCP Authorization
specification (2025-11-25), shipped as a single Go binary with an embedded
React Admin UI.

### Added

- **Cross-App Access (XAA)** — enterprise federation via external
  authorization assertions: a trusted upstream authorization server signs a
  JWT asserting the user's identity, which the client exchanges at
  `/oauth/token` through the JWT Bearer flow (RFC 7523). No login UI — the
  upstream AS has already authenticated the user. This is the basis for
  enterprise-managed auth across applications.
- **OAuth 2.1 + MCP Authorization** — authorization code with PKCE, the
  Protected Resource Metadata document (RFC 9728), and Authorization Server
  Metadata discovery (RFC 8414).
- **Grant types** — client credentials, token exchange (RFC 8693), and JWT
  Bearer (RFC 7523, the foundation for XAA).
- **Token issuance & lifecycle** — JWT and opaque access tokens, refresh
  with rotation, introspection (RFC 7662), and revocation (RFC 7009).
- **DPoP** sender-constrained tokens (RFC 9449).
- **Broker / Connect flows** — mint tokens for downstream resources and
  broker upstream-provider connections, with at-rest encryption via an AES
  master key or HashiCorp Vault Transit.
- **OIDC federation** — front the authorization server with an upstream OIDC
  identity provider.
- **Dynamic Client Registration** (RFC 7591).
- **Admin UI + REST API** — manage clients, resources, scopes, grants, and
  issuances from the embedded console or the admin API.
- **SDKs** for Go, TypeScript, and Python (auth client + resource server).
- **Deployment** — Docker image (`authplane/authserver`), Helm chart, and
  standalone binary; SQLite or PostgreSQL storage.
