# Sign in with Facebook (plain OAuth 2.0 upstream login)

*Context: this is one provider page of [Sign in with a plain OAuth 2.0 provider](oauth2.md), part of [Guides — Federation](README.md). The generic page explains the settings, the limits and the errors that apply to every provider.*

**Audience:** Operator who wants users to sign in to Authplane with their Facebook account, with no OpenID Connect broker (Keycloak, Dex) in front.

## How it works

Facebook Login for the web is plain OAuth 2.0: it issues an access token, not an ID token, and the user is read from the Graph API (`/me`). Authplane signs users in with its generic [plain OAuth 2.0 mode](oauth2.md) (`oidc.protocol: oauth2`); this page gives only what is specific to Facebook.

**Tested live:** yes, with a real Meta app (Graph v21.0, `client_secret_post`, `appsecret_proof` on), most recently on 2026-12-12. Checked: the PKCE redirect, first and returning sign-in mapping to one user, an unknown `state` refused, no secret or token in the log, and a changed app refused at startup.

## Steps

### 1. Create the Meta app

1. In the [Meta for Developers](https://developers.facebook.com/apps/) console, create an app with the **Authenticate and request data from users with Facebook Login** use case.
2. Under **Facebook Login → Settings**, add `https://<your-authserver-domain>/oidc/callback` to **Valid OAuth Redirect URIs**. Leave **Use Strict Mode for redirect URIs** on.
3. Under **App settings → Advanced**, turn on **Require App Secret**. Graph then refuses `/me` calls without `appsecret_proof`, and Authplane sends it (`userinfo_appsecret_proof: true`).
4. Under **App settings → Basic**, copy the **App ID** and **App Secret**.
5. Add the `email` permission. Until the app passes App Review, only people with a role on the app (or test users) can sign in.

### 2. Configure Authplane

Put the App Secret in an environment variable and reference it:

```yaml
# Verified against docs/reference/configuration.md#config-oidc
oidc:
  enabled: true
  protocol: oauth2
  display_name: "Facebook"
  client_id: "123456789012345"
  client_secret_ref: CONNECTOR_FACEBOOK_APP_SECRET
  redirect_uri: "https://auth.example.com/oidc/callback"
  authorization_endpoint: "https://www.facebook.com/v21.0/dialog/oauth"
  token_endpoint: "https://graph.facebook.com/v21.0/oauth/access_token"
  userinfo_endpoint: "https://graph.facebook.com/v21.0/me?fields=id,name,email"
  token_endpoint_auth_method: client_secret_post
  userinfo_appsecret_proof: true
  scopes: ["email", "public_profile"]
  claims:
    subject: id
```

- **Pin the Graph version** (`v21.0` above) in all three URLs and move it forward before Meta retires it. Changing only the version is not a change of upstream.
- **`claims.subject: id`** must be set: Facebook's user id. Authplane does not check this at startup; the default `sub` is not in Graph's reply, so sign-in fails. Authplane refuses a subject member the user can edit (`email`, `name`, `login`, `username`, `preferred_username`, `nickname`).
- **`token_endpoint_auth_method: client_secret_post`** sends the app id and secret as form fields, which is what Graph expects.
- `claims.email` and `claims.name` default to `email` and `name`, which match Graph.

Each setting also has an `AUTHPLANE_OIDC_*` environment variable; see [the generic settings](oauth2.md#generic-settings).

### 3. Restart and sign in

<!-- gate1-skip: needs a running server configured with a real Meta app -->
```bash
# Verified against docs/reference/http-api.md#http-public-oidc-start
curl -sI "https://auth.example.com/oidc/start?redirect=/" | grep -i '^location'
# Expect: https://www.facebook.com/v21.0/dialog/oauth?client_id=...&code_challenge=...&code_challenge_method=S256&redirect_uri=...&response_type=code&scope=email+public_profile&state=...
```

Sign in through the "Continue with Facebook" button, then check the user:

```bash
# Verified against docs/reference/cli.md#cli-admin-user-list
authserver admin user list
```

## Things to know

- **Users without an email.** People who registered with a phone number, or who decline the `email` permission, have no email. They still sign in; the account simply has none.
- **Emails are stored unverified.** Graph's `verified` field describes the Facebook account, not the email address, so do not map it as `email_verified`.
- **A new Meta app is a new upstream.** Facebook user ids are app-scoped. On a database that already has Facebook users, a different `client_id` is refused at startup; see [Changing the upstream provider](oidc.md#changing-the-upstream-provider).

## What can go wrong

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| Startup fails naming `oidc.claims.subject` | The subject member is one the user can edit, or holds `.` or `[` | Use `claims.subject: id`. |
| Startup fails naming `oidc.userinfo_endpoint` | The URL carries `access_token` or `appsecret_proof`, or is not `https://` | Keep only `?fields=...` in the URL; Authplane adds the token and proof itself. |
| "Authentication failed" (401) and the log shows `OIDC userinfo endpoint error status=400` | "Require App Secret" is on but `userinfo_appsecret_proof` is off | Set `userinfo_appsecret_proof: true`. |
| 401 with `token endpoint returned status 400` | Wrong app secret, a redirect URI that does not match the app's list exactly, or a wrong `token_endpoint_auth_method` | Check the App Secret, the Valid OAuth Redirect URIs and `client_secret_post`. |
| "Sign-in is temporarily unavailable" (500) | Graph could not be reached, or answered 5xx or 429 | Check outbound access to `graph.facebook.com` and retry. |
| Startup refuses: the configured upstream differs from the stored one | The `client_id` or host changed on a database with federated users | See [Changing the upstream provider](oidc.md#changing-the-upstream-provider). |
