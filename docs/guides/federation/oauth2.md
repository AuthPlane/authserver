# Sign in with a plain OAuth 2.0 provider (Facebook, GitHub, and others)

*Context: this is part of [Guides — Federation](README.md). Read [OIDC federation](oidc.md) first: everything there applies, except discovery and ID tokens.*

**Audience:** Operator who wants users to sign in to Authplane with an account at a provider that speaks plain OAuth 2.0 rather than OpenID Connect, with no OpenID Connect broker (Keycloak, Dex) in front.

Authplane's plain OAuth 2.0 sign-in is **generic**: it is not tied to one provider. Any provider works that:

- runs the OAuth 2.0 authorization code flow and checks PKCE (S256);
- returns its token response as JSON when asked with `Accept: application/json`, with `token_type` `bearer`;
- returns the signed-in user from a JSON endpoint called with `Authorization: Bearer <access token>`, with a stable, provider-assigned user id in a top-level member.

If the provider supports OpenID Connect (it issues an ID token and publishes `/.well-known/openid-configuration`), use [OIDC federation](oidc.md) instead: a signed ID token is stronger than a userinfo call.

## Provider pages

Each page gives the provider's app setup and the exact `oidc:` block.

| Provider | Page | Tested live |
|----------|------|-------------|
| Facebook | [Sign in with Facebook](facebook.md) | Yes, last on 2026-12-12 |
| GitHub | [Sign in with GitHub](github.md) | Yes, 2026-12-13 |

For a provider with no page, start from the generic settings below and the provider's own OAuth documentation.

## How it works

With `oidc.protocol: oauth2`, Authplane:

1. redirects the browser to `authorization_endpoint` with `response_type=code`, `client_id`, `redirect_uri`, `state`, `scope` and a PKCE S256 challenge;
2. on the callback, exchanges the code at `token_endpoint` with the PKCE verifier and the client secret;
3. calls `userinfo_endpoint` once with the access token in an `Authorization: Bearer` header (plus `appsecret_proof` when set), then drops the token;
4. provisions the user on first sign-in and finds them again by the member `claims.subject` names, exactly as with OIDC. Accounts are never linked by email.

Authplane fetches no discovery document or JWKS in this mode, and startup makes no request to the provider.

## Generic settings

```yaml
# Verified against docs/reference/configuration.md#config-oidc
oidc:
  enabled: true
  protocol: oauth2
  display_name: "Example"                 # the button reads "Continue with Example"
  client_id: "your-client-id"
  client_secret_ref: CONNECTOR_UPSTREAM_SECRET
  redirect_uri: "https://auth.example.com/oidc/callback"
  authorization_endpoint: "https://provider.example/oauth/authorize"
  token_endpoint: "https://provider.example/oauth/token"
  userinfo_endpoint: "https://api.provider.example/me"
  token_endpoint_auth_method: client_secret_post   # or client_secret_basic (the default)
  scopes: ["profile", "email"]            # sent as given; no openid scope is added
  claims:
    subject: id                           # the provider's stable user id (default: sub)
    email: email                          # default: email
    name: name                            # default: name
```

| Setting | What it does |
|---------|--------------|
| `protocol: oauth2` | Turns on this mode. Without it, `oidc:` is OpenID Connect and needs `issuer`. |
| `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint` | Required. `https://` only (`http://` only for `localhost`). The userinfo URL may carry its own query (for example `?fields=id,name,email`), but never `access_token` or `appsecret_proof`. |
| `token_endpoint_auth_method` | `client_secret_basic` (default) sends the id and secret in an HTTP Basic header, form-encoded first as RFC 6749 §2.3.1 requires. `client_secret_post` sends them as form fields. Use what the provider documents. |
| `scopes` | Sent as one space-separated `scope` parameter. Empty means no `scope` parameter. |
| `claims.subject` | The top-level member of the userinfo reply that holds the user id. It must be a non-empty string or a whole number (kept as its digits). Authplane refuses a member the user can edit (such as `email`, `name`, `login`, `username` or `nickname`), and the member named by `claims.email` or `claims.name`. |
| `claims.email`, `claims.name` | Top-level members copied to the account when they are strings. A missing or `null` member leaves the field empty. |
| `userinfo_appsecret_proof` | Facebook only: adds `appsecret_proof` to the userinfo call. |
| `issuer` | Optional here: only a label in logs and audit. Without it, the label is the scheme and host of `authorization_endpoint`. |

The same settings as environment variables: `AUTHPLANE_OIDC_PROTOCOL`, `AUTHPLANE_OIDC_AUTHORIZATION_ENDPOINT`, `AUTHPLANE_OIDC_TOKEN_ENDPOINT`, `AUTHPLANE_OIDC_USERINFO_ENDPOINT`, `AUTHPLANE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD`, `AUTHPLANE_OIDC_USERINFO_APPSECRET_PROOF`, `AUTHPLANE_OIDC_CLAIMS_SUBJECT`, `AUTHPLANE_OIDC_CLAIMS_EMAIL`, `AUTHPLANE_OIDC_CLAIMS_NAME` (see [env-vars reference](../../reference/env-vars.md)).

## Things to know

- **The provider must check PKCE.** In this mode there is no ID token and no nonce: the PKCE verifier is what stops a stolen authorization code from being used in another browser. Authplane always sends S256; use this mode only with a provider that checks it.
- **Users without an email.** When the provider sends no email (or `null`), the user still signs in; the account simply has none. Accounts are never linked by email.
- **Emails are stored unverified.** This mode reads no `email_verified` value.
- **One upstream per database.** Provider user ids are usually scoped to the app. On a database that already has federated users, a different `client_id` or userinfo origin (scheme, host and port; the path is ignored) is refused at startup; see [Changing the upstream provider](oidc.md#changing-the-upstream-provider).
- **No groups** come from an OAuth 2.0 provider, and `include_groups_scope` is ignored in this mode.
- Responses over 1 MiB are refused, never truncated.

## What can go wrong

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| Startup fails naming `oidc.claims.subject` | The subject member is one the user can edit, or holds `.`, `[` or `]` | Name the provider's stable user id member (often `id`). |
| Startup fails naming one of the endpoints | Not `https://`, has a fragment, or the userinfo URL carries `access_token` or `appsecret_proof` | Fix the URL; Authplane adds the token itself. |
| 401 and the log shows `token response has no usable access_token` | The provider refused the code but answered HTTP 200 with an `error` member (GitHub does this), or answered in a format other than JSON | Check the client secret, the redirect URI and `token_endpoint_auth_method`. |
| 401 with `token endpoint returned status 400` or `401` | Wrong secret, a redirect URI that does not match the app's list exactly, or the wrong `token_endpoint_auth_method` | Check them against the provider's app settings. |
| 401 with `userinfo member "sub": missing` | `claims.subject` was left at its default | Set `claims.subject` to the provider's id member. |
| "Sign-in is temporarily unavailable" (500) | The provider could not be reached, or answered 5xx or 429 | Check outbound access to the provider's hosts and retry. |
| Startup refuses: the configured upstream differs from the stored one | The `client_id` or userinfo origin changed on a database with federated users | See [Changing the upstream provider](oidc.md#changing-the-upstream-provider). |
