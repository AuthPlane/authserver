<!-- Hand-maintained reference. Keep in sync with internal/domain/audit/entity.go. -->

# Audit events

Every state-changing operation in the authorization server emits an audit record via the [`audit.Service`](../../internal/services/audit.go). Each record carries an `Action` (one of the constants declared in [`internal/domain/audit/entity.go`](../../internal/domain/audit/entity.go)), an `ActorID` (user id, client id, or `"system"` / `"admin"`), a `ClientID`, a source `ip`, a free-form `Detail` string (canonically `key=value key=value ...` so it is greppable), and the OTel trace id of the request that triggered the emit. This page is the authoritative catalog of every action name and the detail keys it carries.

The `ip` field is filled for every event raised while serving an HTTP request, on both the public and admin listeners: the middleware stamps the connection's `RemoteAddr` (never `X-Forwarded-For`) on the request context and the audit service copies it onto any event whose emit site left it empty. Events raised outside a request keep an empty `ip` — the keystore listener, the purge loops, and anything an `authserver admin …` CLI command records.

The `Detail` column lists the keys you can expect to see in the canonical `key=value` payload. Optional keys are wrapped in square brackets. The `Emitted by` column names the function that builds the event and the file it lives in, so you can open the exact format string; line numbers are not cited because they rot. Most emits live in the service layer; a few fire from the HTTP handler that owns the decision, and the cited path says which.

| Action | Detail keys | Emitted by | Example query |
| --- | --- | --- | --- |
| `token.issued` | `family` | `exchangeCode` in `internal/services/token.go` | `WHERE action='token.issued'` |
| `token.refreshed` | `family` | `refreshToken` in `internal/services/token.go` | `WHERE action='token.refreshed'` |
| `token.issue_denied` | `reason` (the OAuth error code the client received — including `server_error`, so "denied" means "did not issue", not "refused a credential") | `ExchangeCode` in `internal/services/token.go`, through `recordDenied` | `WHERE action='token.issue_denied' AND detail NOT LIKE '%reason=server_error%'` |
| `token.refresh_denied` | `reason` (same convention) | `RefreshToken` in `internal/services/token.go`, through `recordDenied` | `WHERE action='token.refresh_denied' AND detail LIKE '%reason=invalid_grant%'` |
| `token.revoked` | `family` (a refresh token's family) \| `access_token jti revoked_in` (`revoked_in` lists the records the call wrote: `machine_token`, `issuance`, `denylist`) \| `machine_jti` (admin) | `RevokeToken` / `recordAccessTokenRevoked` in `internal/services/revocation.go`, `RevokeToken` in `internal/services/admin.go` | `WHERE action='token.revoked'` |
| `auth_code.reused` | `code_reuse session verifier` | `handleCodeReuse` in `internal/services/token.go` | `WHERE action='auth_code.reused' AND detail LIKE '%verifier=valid%'` (a replayer who proved PKCE and the session's `client_id` — the strongest reuse signal the server emits). `actor_id` and `client_id` are the user and client the code was issued to, not the replayer |
| `family.revoked` | `reuse_detection family` (refresh-token reuse) \| `code_reuse family` (authorization-code reuse) | `revokeFamilyHalf` in `internal/services/token.go`, reached from `revokeFamilyOnReuse` or `handleCodeReuse` | `WHERE action='family.revoked'` (reuse alarm — the detail prefix says which path) |
| `family.revocation_failed` | `reuse_detection family path half` \| `code_reuse family path half` | `reportReuseHalfFailure` in `internal/services/token.go`, reached from `revokeFamilyHalf` | `WHERE action='family.revocation_failed'` (reuse detected, family could not be revoked — still live) |
| `family.denylist_failed` | `reuse_detection family path half` \| `code_reuse family path half` | `reportReuseHalfFailure` in `internal/services/token.go`, reached from `denylistFamilyJTIs` | `WHERE action='family.denylist_failed'` (the family's access-token JTIs could not be denylisted; additive to the family row above, never instead of it) |
| `token.introspected` | `jti issuing_client` (actor blank; `client_id` carries the *requesting* client, which is not always the token's owner) | `IntrospectToken` in `internal/services/introspection.go` | `WHERE action='token.introspected'` |
| `token.introspect_denied` | `reason [jti]` | `recordDenial` in `internal/services/introspection.go` | `WHERE action='token.introspect_denied' AND detail LIKE '%reason=caller_not_authorized_for_token%'` |
| `token.exchanged` | `jti sub subject_client actor_client type scopes` (basic) · `jti sub subject_client actor_client type=mint_dispatch resource scopes chain_kind via_link` (registry mint) · `jti sub subject_client actor_client type=broker_dispatch resource scopes chain_kind via_link` (registry broker) | `Exchange` (basic) / `dispatchMint` / `dispatchBroker` / `dispatchFrontedBroker` in `internal/services/token_exchange.go` | `WHERE action='token.exchanged' AND detail LIKE '%type=broker_dispatch%'` |
| `token.exchange_denied` | `reason` — includes `subject_token_revoked_during_mint`, `consent_revoked_during_mint`, `subject_recheck_failed` and `consent_recheck_failed`, the four ways the post-mint re-check refuses a token whose authorization changed while it was being minted; `actor_token_revoked` for a revoked `actor_token`; and `subject_token_expired` for a subject token with less than a second left | `recordDenied` and `emitFrontedBrokerDenialAudit` in `internal/services/token_exchange.go` | `WHERE action='token.exchange_denied' AND detail LIKE '%reason=invalid_subject_token%'` |
| `client_credentials.issued` | `jti scopes` | `Exchange` in `internal/services/client_credentials.go` | `WHERE action='client_credentials.issued'` |
| `client_credentials.denied` | `reason` | `recordDenied` in `internal/services/client_credentials.go` | `WHERE action='client_credentials.denied' AND detail LIKE '%reason=invalid_client%'` |
| `jwt_bearer.issued` | `jti idp scopes` | `GrantJWTBearer` in `internal/services/jwt_bearer.go` | `WHERE action='jwt_bearer.issued'` |
| `jwt_bearer.denied` | `reason` | `recordDenied` in `internal/services/jwt_bearer.go` | `WHERE action='jwt_bearer.denied'` |
| `upstream.token.issued` | `provider resource scopes` | `Issue` in `internal/services/broker_issuer.go` | `WHERE action='upstream.token.issued' AND detail LIKE '%provider=github%'` |
| `broker_grant.created` | `provider grant_id version` | `CompleteConnect` in `internal/services/connect.go` | `WHERE action='broker_grant.created'` |
| `broker_grant.revoked` | `provider grant_id` | `Disconnect` in `internal/services/connect.go` | `WHERE action='broker_grant.revoked'` |
| `broker_grant.revoked_admin` | `id user_id broker_provider_id` | `RevokeBroker` in `internal/services/grant_admin.go` | `WHERE action='broker_grant.revoked_admin'` |
| `consent.granted` | `resource scopes` (or empty if no resource) | `GrantConsent` in `internal/services/consent.go` | `WHERE action='consent.granted'` |
| `consent.denied` | `session` | `DenyConsent` in `internal/services/consent.go` | `WHERE action='consent.denied'` |
| `consent_grant.revoked_admin` | `id user_id client_id resource_id revoked_issuances revoked_families [cascade=failed] [family_cascade=failed]` — `revoked_issuances` counts the client's own tokens for the resource plus every token exchanged from them; `revoked_families` the client's refresh families for it; either `failed` marker means live tokens were missed and the row is worth alerting on | `RevokeConsent` in `internal/services/grant_admin.go` | `WHERE action='consent_grant.revoked_admin' AND detail LIKE '%failed%'` |
| `client.registered` | `source=dcr` | `RegisterClient` in `internal/services/dcr.go` | `WHERE action='client.registered'` |
| `client.created_admin` | `name` | `CreateClient` in `internal/services/admin.go` | `WHERE action='client.created_admin'` |
| `client.secret_rotated` | `(empty)` | `RotateClientSecret` in `internal/services/admin.go` | `WHERE action='client.secret_rotated'` |
| `client.updated` | `(empty)` | `UpdateClient` in `internal/services/admin.go` | `WHERE action='client.updated'` |
| `client.suspended` | `(empty)` | `SuspendClient` in `internal/services/admin.go` | `WHERE action='client.suspended'` |
| `client.revoked` | `(empty)` | `RevokeClient` in `internal/services/admin.go` | `WHERE action='client.revoked'` |
| `client.reactivated` | `(empty)` | `ReactivateClient` in `internal/services/admin.go` | `WHERE action='client.reactivated'` |
| `client.deleted` | `force` | `DeleteClient` in `internal/services/admin.go` | `WHERE action='client.deleted'` |
| `user.created` | `user` | `internal/services/admin.go` (`CreateUser`) | `WHERE action='user.created'` |
| `user.updated` | `user` | `UpdateUser` in `internal/services/admin.go` | `WHERE action='user.updated'` |
| `user.deleted` | `user force revoked issuances` (`revoked` counts the refresh families revoked, `issuances` the Mint issuances) | `DeleteUser` in `internal/services/admin.go` | `WHERE action='user.deleted'` |
| `user.disabled` | `user` | `DisableUser` in `internal/services/admin.go` | `WHERE action='user.disabled'` |
| `user.enabled` | `user` | `EnableUser` in `internal/services/admin.go` | `WHERE action='user.enabled'` |
| `xaa.idp_registered` | `idp issuer` | `RegisterIDP` in `internal/services/xaa_idp.go` | `WHERE action LIKE 'xaa.idp_%'` (who changed the set of trusted IdPs) |
| `xaa.idp_updated` | `idp enabled` | `UpdateIDP` in `internal/services/xaa_idp.go` | `WHERE action='xaa.idp_updated'` |
| `xaa.idp_deleted` | `idp issuer` | `DeleteIDP` in `internal/services/xaa_idp.go` | `WHERE action='xaa.idp_deleted'` |
| `xaa.policy_created` | `policy idp` | `CreatePolicy` in `internal/services/xaa_policy.go` | `WHERE action LIKE 'xaa.policy_%'` |
| `xaa.policy_updated` | `policy idp enabled` | `UpdatePolicy` in `internal/services/xaa_policy.go` | `WHERE action='xaa.policy_updated'` |
| `xaa.policy_deleted` | `policy` | `DeletePolicy` in `internal/services/xaa_policy.go` | `WHERE action='xaa.policy_deleted'` |
| `xaa.mapping_created` | `mapping idp local_user` | `CreateMapping` in `internal/services/subject_mapping.go` | `WHERE action LIKE 'xaa.mapping_%'` |
| `xaa.mapping_deleted` | `mapping` | `DeleteMapping` in `internal/services/subject_mapping.go` | `WHERE action='xaa.mapping_deleted'` |
| `user.force_logout` | `user revoked issuances [incomplete] [delete]` (`incomplete=true`: the revocation failed part-way after revoking the families counted, so retry it; `delete=failed`: a forced delete revoked the user's tokens, then failed to delete the user; both: a forced delete's revocation failed part-way and the delete was not attempted) | `ForceLogoutUser` and `DeleteUser` in `internal/services/admin.go` | `WHERE action='user.force_logout' AND detail LIKE '%delete=failed%'` |
| `user.login` | `(empty)` | `internal/services/user_auth.go` (`Authenticate`) | `WHERE action='user.login'` |
| `user.login_failed` | `reason` (`user_not_found` \| `user_disabled` \| `user_not_local` \| `invalid_credentials` \| `unusable_stored_hash`). The submitted address is not recorded. **`actor_id` is set** — see the note below | `internal/services/user_auth.go` (`denyLogin`) | `WHERE action='user.login_failed'` |
| `auth.locked_out` | `until` (the submitted address is not recorded; `ip` carries the source) | `api/public/oauth/login.go` (`recordLockout`) | `WHERE action='auth.locked_out'` |
| `admin.ui.login` | `api_key_verified` (free text) — the Admin UI calls `POST /admin/auth/verify` on every page load, so this is the highest-volume row and a liveness signal for the key, not a login | `handleAuthVerify` in `api/admin/auth.go` | `WHERE action='admin.ui.login'` (exclude it from volume queries) |
| `key.rotated` | `admin rotated signing key: kid=<kid>` (free text, not `key=value`) | `handleRotateKey` in `api/admin/keys.go` | `WHERE action='key.rotated'` |
| `dcr.mode_updated` | `dcr mode changed from <old> to <new>` (free text) | `handleUpdateDCRSettings` in `api/admin/dcr.go` | `WHERE action='dcr.mode_updated'` |
| `user.oidc_login` | `(empty)` | `AuthenticateOIDC` in `internal/services/oidc.go` | `WHERE action='user.oidc_login'` |
| `user.oidc_login_failed` | `code exchange failed` \| `user disabled` \| `reason=store_error [provider_sub]` \| `reason=email_in_use provider_sub` | `AuthenticateOIDC` in `internal/services/oidc.go` | `WHERE action='user.oidc_login_failed'` |
| `resource.created` | `id slug` | `Create` in `internal/services/resource_admin.go` | `WHERE action='resource.created'` |
| `resource.patched` | `id slug fields` | `Patch` in `internal/services/resource_admin.go` | `WHERE action='resource.patched' AND detail LIKE '%fields=scope_catalog%'` |
| `resource.deleted` | `id slug [cascaded_links]` | `DeleteWithCascade` in `internal/services/resource_admin.go` | `WHERE action='resource.deleted'` |
| `resource.policy.exchange.allowed_client.added` | `(see emit site for exact key list)` | `AddAllowedClient` in `internal/services/resource_admin.go` | `WHERE action='resource.policy.exchange.allowed_client.added'` |
| `resource.policy.exchange.allowed_client.removed` | `(see emit site)` | `RemoveAllowedClient` in `internal/services/resource_admin.go` | `WHERE action='resource.policy.exchange.allowed_client.removed'` |
| `resource.policy.connect.allowed_return_url.added` | `(see emit site)` | `AddAllowedReturnURL` in `internal/services/resource_admin.go` | `WHERE action='resource.policy.connect.allowed_return_url.added'` |
| `resource.policy.connect.allowed_return_url.removed` | `(see emit site)` | `RemoveAllowedReturnURL` in `internal/services/resource_admin.go` | `WHERE action='resource.policy.connect.allowed_return_url.removed'` |
| `resource.policy.runtime.client.added` | `(see emit site)` | `AddRuntimeClientID` in `internal/services/resource_admin.go` | `WHERE action='resource.policy.runtime.client.added'` |
| `resource.policy.runtime.client.removed` | `(see emit site)` | `RemoveRuntimeClientID` in `internal/services/resource_admin.go` | `WHERE action='resource.policy.runtime.client.removed'` |
| `broker_provider.created` | `id slug` | `Create` in `internal/services/broker_provider_admin.go` | `WHERE action='broker_provider.created'` |
| `broker_provider.patched` | `id slug fields` | `Patch` in `internal/services/broker_provider_admin.go` | `WHERE action='broker_provider.patched'` |
| `broker_provider.deleted` | `id` | `Delete` in `internal/services/broker_provider_admin.go` | `WHERE action='broker_provider.deleted'` |
| `fronting_link.created` | `source target scopes` | `Create` in `internal/services/fronting.go` | `WHERE action='fronting_link.created'` |
| `fronting_link.patched` | `source target scopes` | `Patch` in `internal/services/fronting.go` | `WHERE action='fronting_link.patched'` |
| `fronting_link.deleted` | `source target` | `Delete` and `CascadeDeleteForResource` in `internal/services/fronting.go` | `WHERE action='fronting_link.deleted'` |
| `issuance.revoked_admin` | `id subject_user_id client_id resource_id` | `Revoke` in `internal/services/issuance_admin.go` | `WHERE action='issuance.revoked_admin'` |

> **`user.login_failed` carries an `actor_id` that the failed request did not
> authenticate as.** When the submitted address resolves to an account, the row
> names that account's user id; when it resolves to nothing, `actor_id` is empty.
> Both are deliberate — `actor_id` is contracted as a real user id, and there is
> no id to name for an address nobody owns — but the consequence is worth
> knowing before you build forensics on it:
>
> - An unauthenticated `POST /login` writes a row against **someone else's**
>   indexed `actor_id`. A per-actor query (`?actor_id=`) therefore returns rows
>   an attacker caused, not only actions that account took. Read
>   `user.login_failed` as *"someone tried to log in as this account"*, never as
>   *"this account did something"*.
> - The volume a third party can add to one account's timeline is bounded by the
>   auth-failure lockout, which caps failures per identity per source address.
>   An attacker with many source addresses raises that ceiling.
> - The opposite gap matters too: probes against addresses that resolve to
>   nothing carry no `actor_id`, so a per-actor query cannot see enumeration
>   sweeps at all. Query those by `action` and `reason=user_not_found` instead.

### `token.introspect_denied` reasons

Every non-successful introspection records one row. The `reason` value says which
check refused, and `jti` is present only once the token has been parsed — so its
absence marks a request that failed before the token was understood.

| `reason` | Meaning |
| --- | --- |
| `client_not_found` | *(not recorded — see below)* No client matched the presented `client_id`. |
| `public_client` | *(not recorded — see below)* The caller has no secret. Introspection accepts confidential clients only (RFC 6749 §2.3). |
| `missing_client_secret` | *(not recorded — see below)* The caller sent no `client_secret`. |
| `invalid_client_secret` | The caller sent a `client_secret` that did not verify. |
| `client_not_active` | The caller is suspended or revoked. Recorded only after its secret verified, so it is not a status oracle. |
| `invalid_token` | Signature, issuer, `exp` or `nbf` check failed. Note this covers an ordinary expired token as well as an unparseable one, so it is not by itself a sign of probing. |
| `caller_not_authorized_for_token` | The caller neither issued the token nor is authorized to act AS a Resource the token names in `aud`. **This is the probing signal**; pair it with `client_id` to see who is asking. |
| `ambiguous_runtime_binding` | Two Resources answer to one slug or URI in the token's `aud`, so the AS will not guess which was meant. An operator mistake, not a caller one — kept apart from the probing signal so a misconfiguration does not read as a scan. |
| `token_revoked` / `machine_token_revoked` | The token's `jti` is revoked. |
| `issuance_revoked` | The token's issuance row is revoked — by a consent-grant revocation (the token, or a token it was exchanged from, was minted under that grant) or by an admin single-issuance revoke. |
| `issuing_client_inactive` | The client the token was issued to is suspended, revoked or gone. |
| `subject_inactive` | The user the token represents is disabled or gone. |

The client-authentication reasons are the ones a caller can trigger without
holding a valid token, so a rising rate on them is the shape of a scan. Pair
`client_id` with `ip` to tell one scanner from many.

Six outcomes are deliberately **not** recorded.

Three are the AS failing to decide rather than the caller failing to qualify: a
JWKS that could not be assembled, a revocation store that errored, and a resource
lookup that failed. None of them is a verdict on the caller, and during such an
outage every call takes that path — so auditing them would bury the probing
signal under an incident and amplify writes just as the database is least able
to absorb them. All three surface as an error/warn log and in the
`authserver_introspection_total{result="inactive"}` metric instead.

The other three are the client-authentication refusals a caller reaches
**without proving a credential**: an unrecognized `client_id`, a public client,
and an omitted `client_secret`. Audit writes are synchronous, so recording those
would let an anonymous loop drive one indexed `INSERT` per request. A public
`client_id` is no protection — it travels in the authorize URL and in browser
redirects — so an attacker who has seen one could aim the writes at a chosen
client's trail rather than merely at the table. They surface as a debug log and
in the `result="error"` metric.

The two client-authentication refusals that *are* recorded cost the caller
something: `invalid_client_secret` pays a full secret comparison, and
`client_not_active` is reached only once that secret verified.

## Constants not yet wired to an emit site

These action constants are declared in [`internal/domain/audit/entity.go`](../../internal/domain/audit/entity.go) but are not yet referenced by a production emit site (they are reserved for future wiring or are emitted only by tests). They are listed here so consumers of the audit log do not assume they will appear:

- `auth.denied`
- `upstream.token.refreshed`

## See also

- Schema: [`audit_events` table](../../migrations/postgres/) (Postgres) / [`audit_events` table](../../migrations/sqlite/) (SQLite).
- Query API: [`GET /admin/audit`](http-api.md#http-admin-audit-list) — filters `action`, `actor_id`, `client_id`, `since`, `until` (RFC 3339; `since` is bounded by `admin.audit_max_lookback`), `limit`, `offset`.
- Domain entity: [`internal/domain/audit/entity.go`](../../internal/domain/audit/entity.go).
