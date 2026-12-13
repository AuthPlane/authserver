# Upgrading to 0.2.5

**For:** Operators on 0.2.0 to 0.2.4.
**Time:** about 10 minutes of checks, then one restart.
**Prereqs:** A backup of the database and the signing keys ([backup and purge](backup-and-purge.md)). The full list of changes is in the [CHANGELOG](../../../CHANGELOG.md).

0.2.5 is a patch release with **no schema migration**: the database is the same as 0.2.4's. If you need to roll back, the 0.2.4 image starts on the same data. Read the checks below before you roll it out. Each one names a setting or a client behaviour that changes on the first start or the first request.

## Before you upgrade

1. **Helm: the Admin API has its own Service.** Chart 0.4.5 moves port 9001 to an always-`ClusterIP` Service named `<release>-admin`. Port-forwards and scrape configs that reach 9001 through the main Service must use it, for example `kubectl port-forward svc/authplane-admin 9001:9001`. `adminIngress` and the ServiceMonitor follow by themselves. `config.oidc.include_groups_scope` now defaults to `true`, as on the server: the chart asks for the `groups` scope when the IdP's discovery document lists it. To keep sign-in without it, set `config.oidc.include_groups_scope: false`.
2. **A keyless dev admin port moves to loopback.** With a localhost issuer, no `admin.api_key` and the default `admin.address`, the admin port answers only on the same machine. In a container or a pod that means only from inside it, so a published admin port stops answering. Set `admin.api_key` (recommended), or set `admin.address: "0.0.0.0:9001"`.
3. **The upstream IdP is recorded on the first start.** A server with OIDC on records its configured upstream on the first 0.2.5 start. After that, change `oidc:` to another provider only on a database without federated users. Otherwise, see [Changing the upstream provider](../federation/oidc.md#changing-the-upstream-provider).
4. **jwt-bearer clients that send a blank `scope`.** A whitespace-only `scope` now behaves like an omitted one. It gets the client and assertion scopes, not the policy's scope list, and is refused with `403 access_denied` when no enabled policy covers them. Send an explicit `scope` within the policy.
5. **Behind Envoy, Istio or a cloud load balancer?** The Admin API now closes idle keep-alive connections after `admin.idle_timeout` (default 120 s), and a request body must arrive within 30 s. Raise `admin.idle_timeout` above your proxy's idle window.
6. **Scripts that list clients or tokens.** `GET /admin/clients`, `/admin/tokens` and `/admin/users/{id}/tokens` refuse `limit` above 500 with `400`. Page with `offset`.
7. **DCR mode set through the admin API.** On a server with the admin API enabled, a mode set through the admin API or `authserver admin dcr set` now always wins over `dcr.mode`. The server logs it at startup when the two differ. If you manage DCR only in the config file, check `GET /admin/settings/dcr` first.

## Roll out

- **Docker or Compose:** pin `authplane/authserver:0.2.5` and restart.
- **systemd:** follow [systemd](systemd.md) with `VERSION=0.2.5` and restart.
- **Helm:** chart 0.4.5 carries appVersion 0.2.5: `helm upgrade authplane charts/authplane -f values-production.yaml --atomic --timeout 5m`.
- **Several replicas on PostgreSQL:** replace them one at a time. With no migration, 0.2.4 and 0.2.5 replicas serve side by side, and tokens minted on either verify on both.
- **Building from source:** needs Go 1.27.5 or later.

## What users may notice once

- **A sign-in in flight during the restart fails once.** The upstream sign-in state and its cookie changed, so a sign-in started on the old server and finished on 0.2.5 must be retried. A `redirect` on `/oidc/start` longer than 944 bytes is refused with `400`.
- **Broker scopes without recorded grants.** A user whose upstream connection was made with a provider that left `scope` out of its token response is asked to connect again (`consent_required`) when a vend needs a Broker scope with no `upstream` mapping.
- **Public clients that use DPoP.** A refresh token issued to a public client with a DPoP proof is now bound to that key, so the client must sign every refresh with the same key. Refresh tokens issued before the upgrade, or without a proof, work as before. Turning `dpop.enabled` off later makes bound refresh tokens unusable, and those clients must sign in again.
- **Force-logout and user deletion fail loudly.** A store failure while revoking a user's tokens now fails the command instead of logging a warning. Deleting a user without `--force` also revokes their tokens.

## Check it worked

- `authserver version` prints `0.2.5`, and `GET /livez` and `GET /ready` answer `200`.
- `GET /.well-known/oauth-authorization-server` answers, and an existing client still signs in and refreshes.
- Tokens issued before the upgrade still introspect as active, and revoked ones stay revoked.
- With OIDC on, the startup log records the upstream binding once, and federated users sign in as before.
