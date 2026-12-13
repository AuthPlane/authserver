# OIDC Federation — Delegate Login to Okta, Entra ID, Google Workspace, or Auth0

*Context: this is part of [Guides — Federation](README.md). Start with the primer if you haven't.*

**Audience:** Operator running Authplane for a team that already has a corporate IdP. After this recipe, users click "Continue with &lt;your IdP&gt;" on the Authplane login page and Authplane auto-provisions a local account from the ID-token claims on first login and finds it again by the IdP's `sub` on every later one.

## What you'll achieve in 15 minutes

- One upstream OIDC provider wired into Authplane via a single config block (`oidc:`).
- Users authenticated at the IdP land on Authplane with their email and name auto-populated.
- Optionally, local password login disabled — every user must come in via the IdP.

## Prereqs

- Authplane authserver running on an HTTPS issuer URL. See [Deploy guides](../deploy/).
- An OAuth/OIDC application registered with your IdP, with **`https://<your-authserver-domain>/oidc/callback`** in its redirect URIs allowlist.
- The IdP's issuer URL, client ID, and client secret in hand.
- The `authserver admin …` commands below must run with the server's configuration (`--config`, or the server's `AUTHPLANE_*` environment) — the per-deployment forms are in [Admin CLI → Run the CLI against the server's data](../operate/admin-cli.md#run-the-cli-against-the-servers-data). Run bare, the CLI acts on a default SQLite database in the working directory, not the server's.
- Concept context: [Identity and federation](../../concepts/identity-and-federation.md), [glossary — JWT](../../concepts/glossary.md#glossary-jwt).

## How it works (one paragraph)

User clicks the federation button on Authplane's login page; Authplane redirects to the IdP; the IdP authenticates the user; the IdP redirects back to `/oidc/callback` with an authorization code; Authplane exchanges the code for an ID token, looks the user up by the IdP's subject (`sub`), and creates a new local account on first login, filling `email` and `name` when the IdP sends them. An existing local account is never linked by email. The rest of the OAuth flow (consent, scope grant, token issuance) is unchanged. Full sequence in [Reference → Flow 14](../../reference/flows.md).

## Steps

### 1. Pick your IdP and grab the issuer URL

| IdP | Issuer URL | Notes |
|-----|-----------|-------|
| Google Workspace | `https://accounts.google.com` | Restrict by `hd` claim if you need a single domain. |
| Okta | `https://<your-org>.okta.com` | Use the org URL, not the auth-server URL. |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | Use `common` for multi-tenant apps. |
| Auth0 | `https://<your-tenant>.auth0.com/` | Trailing slash required. |
| Dex (broker for multi-IdP) | `https://dex.example.com` | Use `connector_id` to pre-select a Dex connector. |

### 2. Register the redirect URI at the IdP

Add **exactly** `https://<your-authserver-domain>/oidc/callback` to the IdP's authorized redirect URIs. Trailing slashes, protocol, and port must match exactly. The path `/oidc/callback` is verified against [`docs/reference/http-api.md#http-public-oidc-callback`](../../reference/http-api.md#http-public-oidc-callback).

### 3. Configure Authplane

Add to `config.yaml` (all keys verified against [`docs/reference/configuration.md#config-oidc`](../../reference/configuration.md#config-oidc)):

```yaml
# Verified against docs/reference/configuration.md#config-oidc
oidc:
  enabled: true
  issuer: https://<your-org>.okta.com
  client_id: "0oab1c2d3eFgHiJkL4x7"
  client_secret: "<from IdP — prefer client_secret_ref>"
  display_name: Okta            # button text on the login page
  redirect_uri: https://auth.example.com/oidc/callback
  scopes: [openid, email, profile]
  show_local_login: true        # false disables password login: no form, POST /login answers 404
```

`show_local_login: false` turns local password login off, not just the form:
`POST /login` answers 404 for every account, including any local admin. Only the
browser password flow is affected — the admin API still authenticates with its
API key, and the `authserver admin` CLI works directly against the datastore, so
neither depends on local login. If the IdP becomes unavailable and you need
password sign-in back, set `AUTHPLANE_OIDC_SHOW_LOCAL_LOGIN=true` (or the YAML
key) and restart authserver.

Or via environment variables (verified against [`docs/reference/env-vars.md`](../../reference/env-vars.md)):

<!-- gate1-skip: OIDC client credentials must be obtained from the IdP per-deployment; this block is illustrative -->
```bash
# Verified against docs/reference/env-vars.md (AUTHPLANE_OIDC_*)
export AUTHPLANE_OIDC_ENABLED=true
export AUTHPLANE_OIDC_ISSUER=https://<your-org>.okta.com
export AUTHPLANE_OIDC_CLIENT_ID=0oab1c2d3eFgHiJkL4x7
export AUTHPLANE_OIDC_CLIENT_SECRET=...
export AUTHPLANE_OIDC_REDIRECT_URI=https://auth.example.com/oidc/callback
```

### 4. Per-provider quirks

- **Google Workspace** — to restrict logins to a single Workspace domain, configure the IdP-side hosted-domain restriction (Google's `hd` parameter) on the OAuth app; Authplane does not filter the `hd` claim itself.
- **Microsoft Entra ID** — multi-tenant apps must use `common` in the issuer; Authplane accepts any tenant that the app trusts. To restrict to one tenant, replace `common` with the tenant GUID.
- **Auth0** — issuer URL requires the trailing slash. Without it, JWKS discovery fails.
- **Okta** — confirm you're using the org URL (`https://acme.okta.com`) and not the auth-server URL (`https://acme.okta.com/oauth2/default`). The org URL hosts `/.well-known/openid-configuration` at the root.
- **Dex** — set `oidc.connector_id` to pre-select a connector (`github`, `ldap`, …) so users skip Dex's chooser page.
- **An IdP on a private network** (Keycloak, Dex or Authentik on the same host, in docker-compose or inside the cluster) — AuthPlane's outbound guard refuses loopback, RFC 1918 and link-local addresses, so set `oidc.allow_private_addresses: true` (`AUTHPLANE_OIDC_ALLOW_PRIVATE_ADDRESSES=true`). Without it, an issuer on `localhost` or a private IP fails config validation, and a hostname that resolves to a private address fails at startup with `ssrf: blocked connection to private IP`; both errors name the setting. With `oidc.protocol: oauth2` it also lets the three configured endpoints name a private address. Link-local addresses (the cloud metadata endpoint) stay blocked. The setting changes addresses only, not the scheme: `oidc.issuer` must still be `https://` unless its host is `localhost`, so an in-cluster IdP needs a TLS listener (for example `https://keycloak.auth.svc.cluster.local`), not `http://keycloak:8080`. It is allowed with a production `server.issuer` and logs a startup warning; see [hardened deployment](../deploy/hardened-deployment.md#oidc-reaching-an-idp-on-a-private-network-oidcallow_private_addresses).

### 5. Restart and verify the login page

```bash
# Verified against docs/reference/http-api.md#http-public-oidc-start
curl -sI https://auth.example.com/oidc/start
# Expect: 302 redirect to your IdP's /authorize with client_id, scope=openid email profile, state=<opaque sealed value>
```

## Verify end-to-end

1. Open `https://auth.example.com/` in a fresh browser.
2. The login page should now show a button labeled with your `display_name` (e.g. "Continue with Okta").
3. Click it. You should land at the IdP's login page. Authenticate.
4. The IdP redirects you back to `/oidc/callback`, then to wherever the original `/oauth/authorize` request was headed (or the Authplane home page if you started cold).
5. Confirm a local user was provisioned:

```bash
# Verified against docs/reference/cli.md#cli-admin-user-list
authserver admin user list | grep your-email@example.com
# Expect: one row, federated identity present in the user record
```

## What can go wrong

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| OIDC button doesn't appear on the login page | `oidc.enabled` is not `true`, or the server didn't reload config | Verify `AUTHPLANE_OIDC_ENABLED=true` (or YAML); restart authserver. |
| "OIDC authentication failed. Please try again." after IdP login | JWKS unreachable, signature failure, or `client_secret` wrong | Tail authserver logs — `WARN OIDC authentication failed error=<reason>` (`handleOIDCCallback` in `api/public/oauth/oidc.go`). Verify the IdP's `/.well-known/openid-configuration` is reachable from authserver's network. |
| Logins fail only for ID tokens signed with one IdP key | AuthPlane skipped that key of the IdP's JWKS: an RSA key over 4096 bits, or a key type it does not support. The log shows `WARN OIDC JWKS key skipped` (or `configured OIDC JWKS key skipped` for a JWKS set in config) with the key's `kid` | Have the IdP sign ID tokens with an RSA key of 2048 to 4096 bits or an EC key. |
| IdP returns `redirect_uri mismatch` | The URL registered at the IdP does not exactly match `oidc.redirect_uri` | Compare character-for-character — protocol, host, port, path, and trailing slash all matter. |
| Federated user's account has no email | The IdP did not return an `email` claim in the ID token | Sign-in still works — users are keyed on the IdP's `sub`. To populate the email, add `email` to `oidc.scopes` and expose the claim in the IdP-side app config; it is filled in on the next login. |
| "The email address your identity provider shared is already used by another account" (HTTP 409) on first IdP login | The IdP asserted an email that a local (or another federated) account already holds. Authplane does not link accounts by email, so the login is refused and audited as `user.oidc_login_failed` with `reason=email_in_use` | Decide which account is the user's: give the other account a different email (`authserver admin user update`) or delete it, then retry the IdP login. |
| `/oidc/start` answers 400 "The sign-in link is too long" | Its `redirect` parameter is over 944 bytes (`WARN OIDC start refused: redirect too long`) | Shorten the post-login target; a long query string usually belongs in the app, not in the redirect. |
| "Sign-in is temporarily unavailable" (500) on `/oidc/start` or `/oidc/callback` | The session cookie settings could not be read: the log shows `ERROR OIDC state cookie policy resolution failed` (start) or `... failed on callback` (callback). The callback expires the state cookie and sends no token request | Fix the store or provider that serves the session cookie settings, then start the sign-in again. |
| `serve` exits at startup: `oidc.issuer "..." is a loopback or private address` or `ssrf: blocked connection to private IP` | The IdP runs on localhost, a container network or inside the cluster, and the outbound guard refuses private addresses | Set `oidc.allow_private_addresses: true` (see [step 4](#4-per-provider-quirks)). |
| Redirect loop between Authplane and IdP | `oidc.redirect_uri` points to the IdP, not to Authplane | The redirect URI must be **Authplane's** callback (`/oidc/callback`), not the IdP's. |
| "Invalid or expired state. Please try again." on the callback | Browser cookies blocked, multi-tab login race, replayed / stale state, a sign-in started before an upgrade, or two state cookies (`__Host-authserver_oidc_state` on HTTPS, `authserver_oidc_state` otherwise) in the request | One tab per login attempt, then start the sign-in again; ensure the session cookie domain matches the issuer; check `session.secure: true` if issuer is HTTPS. The log line says which check failed — `WARN OIDC state decode failed`, `WARN OIDC state expired`, `WARN OIDC state cookie duplicated`, `WARN OIDC state decoded with an empty field`, or `WARN OIDC state cookie mismatch` (`handleOIDCCallback` in `api/public/oauth/oidc.go`). |
| Login works but the user can't reach `/authorize` afterward | `show_local_login: false` and the user has no consent grants yet | Normal first-time path — the consent screen renders next. If it doesn't, check that the OAuth client redirect URI matches. |
| `POST /login` returns 404 | `show_local_login: false` — local password login is disabled | Expected. Sign in through the IdP button, or set `AUTHPLANE_OIDC_SHOW_LOCAL_LOGIN=true` and restart to restore password login. |

## Changing the upstream provider

Authplane supports **one** upstream provider, and federated users are keyed by that provider's subject (`sub`, or the member `oidc.claims.subject` names). A database is therefore tied to the upstream its federated users came from: pointed at a different upstream, the old users could no longer sign in, and a new user whose subject happens to match an old one would be signed in to that old account.

So the server records the upstream on first start (in the `runtime_settings` table, key `oidc.upstream_binding`) and **refuses to start** when `oidc:` names a different upstream while federated users exist. The upstream is:

- with `protocol: oidc` (the default), the `issuer`, exactly as configured;
- with `protocol: oauth2`, the scheme and host of `userinfo_endpoint` together with `client_id`. A provider API version in the URL path (Facebook's `v21.0`) is not a change, but a new client id is: Facebook user ids are app-scoped, so a new Meta app gives every user a new id.

The startup error names the stored and the configured upstream and the number of federated users. Your choices:

1. **It is a mistake.** Restore the previous `oidc:` settings.
2. **Same provider, new address** (for example the IdP moved to a new issuer URL and still issues the same subjects). Bind the database to the new address and start again:

   ```bash
   # Verified against docs/reference/cli.md#cli-oidc-rebind
   authserver oidc rebind            # prints both upstreams and the user count, changes nothing
   authserver oidc rebind --confirm  # stores the configured upstream
   ```

3. **A different provider.** Delete the federated users (`authserver admin user list`, then `authserver admin user delete --id <id>` (add `--force` for users with active tokens)) or start on a new database. With no federated users left, the server binds itself to the new upstream on its next start.

A database with only local users is never refused; the binding follows the configuration. With `oidc.enabled: false` nothing is checked or changed.

## Limitations

- **One upstream OIDC provider per Authplane instance.** For multiple IdPs, front them with [Dex](https://dexidp.io/) and configure Authplane to use Dex as the single upstream. Switching the upstream on a database with federated users is refused at startup (see [Changing the upstream provider](#changing-the-upstream-provider)).
- **Providers without OpenID Connect** (Facebook, GitHub, other plain OAuth 2.0 providers with a JSON user endpoint) use `oidc.protocol: oauth2`; see [Sign in with a plain OAuth 2.0 provider](oauth2.md).
- **No account linking by email.** Federated users are identified by the IdP's `sub`, not by email. The `email` claim is optional; an email already held by another account blocks that user's first IdP login (see above).
- **No SCIM provisioning yet.** Users are JIT-provisioned on first login. Bulk pre-provisioning is roadmap.

## See also

- [JWT Bearer grant](jwt-bearer-grant.md) — non-interactive sibling for backend assertion exchange.
- [Enterprise-Managed Authorization (XAA)](enterprise-managed-auth-xaa.md) — when you also need per-IdP policy and audit chains.
- [Reference → OIDC callback endpoint](../../reference/http-api.md#http-public-oidc-callback)
- [Topology → OIDC federated login](../../topologies/oidc-federated-login.md) — production deployment diagram.
- [Concepts → Identity and federation](../../concepts/identity-and-federation.md)
