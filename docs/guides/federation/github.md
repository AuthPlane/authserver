# Sign in with GitHub

*Context: this is one provider page of [Sign in with a plain OAuth 2.0 provider](oauth2.md), part of [Guides — Federation](README.md). The generic page explains the settings, the limits and the errors that apply to every provider.*

**Audience:** Operator who wants users to sign in to Authplane with their GitHub account.

## How it works

GitHub's web sign-in is plain OAuth 2.0: it issues an access token, not an ID token, and the user is read from the REST API (`GET /user`). Authplane signs users in with its generic [plain OAuth 2.0 mode](oauth2.md) (`oidc.protocol: oauth2`).

**Tested live:** yes, with a real GitHub OAuth app on 2026-12-13. Checked: the PKCE redirect, first and returning sign-in mapping to one user (numeric id as subject, name filled, email empty when private), an unknown `state` refused, no secret or token in the log, a changed `client_id` refused at startup, and that GitHub refuses a code sent with the wrong PKCE verifier.

## Steps

### 1. Create the GitHub OAuth app

1. In GitHub, open **Settings → Developer settings → OAuth Apps → New OAuth App** (for an organization: the organization's **Settings → Developer settings**).
2. Set **Authorization callback URL** to `https://<your-authserver-domain>/oidc/callback`.
3. Register the app, then **Generate a new client secret**. Copy the **Client ID** and the secret.

A GitHub App's user sign-in works the same way with its own client id and secret.

### 2. Configure Authplane

Put the client secret in an environment variable and reference it:

```yaml
# Verified against docs/reference/configuration.md#config-oidc
oidc:
  enabled: true
  protocol: oauth2
  display_name: "GitHub"
  client_id: "Ov23liExampleClientId"
  client_secret_ref: CONNECTOR_GITHUB_CLIENT_SECRET
  redirect_uri: "https://auth.example.com/oidc/callback"
  authorization_endpoint: "https://github.com/login/oauth/authorize"
  token_endpoint: "https://github.com/login/oauth/access_token"
  userinfo_endpoint: "https://api.github.com/user"
  token_endpoint_auth_method: client_secret_post
  claims:
    subject: id
```

- **`claims.subject: id`** must be set: GitHub's numeric user id, kept as its digits. It never changes, unlike `login`, which a user can rename (Authplane refuses `login` as the subject).
- **No `scopes`** is needed: without a scope, GitHub grants read access to the user's public profile, which is all Authplane reads.
- **`token_endpoint_auth_method: client_secret_post`** sends the client id and secret as form fields, as GitHub documents.
- Authplane asks the token endpoint for JSON (`Accept: application/json`), so GitHub's form-encoded default reply is never used.
- **GitHub Enterprise Server:** use `https://<host>/login/oauth/authorize`, `https://<host>/login/oauth/access_token` and `https://<host>/api/v3/user`.

### 3. Restart and sign in

<!-- gate1-skip: needs a running server configured with a real GitHub app -->
```bash
# Verified against docs/reference/http-api.md#http-public-oidc-start
curl -sI "https://auth.example.com/oidc/start?redirect=/" | grep -i '^location'
# Expect: https://github.com/login/oauth/authorize?client_id=...&code_challenge=...&code_challenge_method=S256&redirect_uri=...&response_type=code&state=...
```

Sign in through the "Continue with GitHub" button, then check the user:

```bash
# Verified against docs/reference/cli.md#cli-admin-user-list
authserver admin user list
```

## Things to know

- **Most users have no email here.** `GET /user` returns `email` only when the user made an email public on their profile; otherwise it is `null` and the account has no email. Authplane does not call `GET /user/emails`.
- **Users without a display name.** `name` is `null` when the user never set one. To show the GitHub handle instead, set `claims.name: login` (it is only copied to the account, never used to find it).
- **User ids are global.** A GitHub user has the same `id` in every app, but Authplane still treats a new `client_id` as a new upstream; see [Changing the upstream provider](oidc.md#changing-the-upstream-provider).
- **PKCE:** GitHub checks S256 PKCE: a code sent with the wrong verifier is refused with `invalid_grant` (tested 2026-12-13). Authplane always sends it.
- **After signing in from the Authplane login page** with no client flow in progress, the browser lands on `/`, which a bare Authplane server does not serve (404). The sign-in still succeeded.

## What can go wrong

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| 401 and the log shows `token response has no usable access_token` | GitHub refused the code (wrong secret, redirect URI not the app's callback URL, code reused or expired). GitHub reports this as HTTP 200 with an `error` member | Check the client secret and the **Authorization callback URL**. |
| 401 with `userinfo member "sub": missing` | `claims.subject` was left at its default | Set `claims.subject: id`. |
| GitHub shows "The redirect_uri is not associated with this application" | `oidc.redirect_uri` differs from the app's callback URL | Make them match exactly. |
| "Sign-in is temporarily unavailable" (500) | `github.com` or `api.github.com` could not be reached, or answered 5xx or 429 | Check outbound access to both hosts and retry. |

The generic page lists [the rest](oauth2.md#what-can-go-wrong).
