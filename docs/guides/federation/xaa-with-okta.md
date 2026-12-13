# Cross App Access with Okta

*Context: this is part of [Guides — Federation](README.md). Start with the primer if you haven't.*

**Audience:** Operator who wants AI agents and apps that sign in with Okta to call an API protected by Authplane, using Okta's Cross App Access (XAA, also called Enterprise-Managed Authorization). Okta decides which agent may act for which user; Authplane checks Okta's decision and mints the access token.

**Tested:** this flow was run end to end against a real Okta org (Okta release 2026.47) with Authplane 0.2.5 on SQLite and on PostgreSQL. The kit that ran it is in [`demo/okta-xaa-live/`](../../../demo/okta-xaa-live/README.md); every value below comes from that run.

## The roles

| Role | Who plays it |
|------|--------------|
| Identity provider | Your Okta org, through its **org** authorization server (`https://<org>.okta.com`, token endpoint `/oauth2/v1/token`) |
| Requesting app | An Okta **AI agent** (or an app) that signs users in with Okta |
| Resource app | An app integration in Okta that stands for your API |
| Resource authorization server | **Authplane** |

## Flow

```
 agent ── 1. sign in user ──────────────▶ Okta org AS ── ID token ──▶ agent
 agent ── 2. token exchange ────────────▶ Okta org AS ── ID-JAG ───▶ agent
          (subject_token = ID token,
           requested_token_type = id-jag,
           audience = Authplane issuer)
 agent ── 3. jwt-bearer grant (ID-JAG) ─▶ Authplane ─── at+jwt ────▶ agent
```

Step 3 is Authplane's part. Okta never calls Authplane during the flow; Authplane reads Okta's signing keys (outbound) and Okta reads Authplane's metadata once, when you save the resource app's Cross App Access settings.

## What Authplane checks

On `POST /oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, Authplane:

1. authenticates the client (client id and secret; a wrong pair is `401 invalid_client`);
2. finds the trusted IdP by the ID-JAG's `iss` (your Okta org URL) and refuses a disabled one;
3. requires header `typ: oauth-id-jag+jwt`, then verifies the signature with Okta's keys, found through OIDC discovery (`https://<org>.okta.com/oauth2/v1/keys`);
4. checks `exp`, `iat` (no older than `xaa.max_assertion_age`, 5 minutes here), `aud` equal to its own issuer, and that `sub`, `client_id` and `jti` are present;
5. requires the ID-JAG's `client_id` to be the authenticated client;
6. spends the `jti` once (a replay is refused);
7. intersects the client's scope with the ID-JAG's `scope` and applies the XAA policy for the IdP and client;
8. maps Okta's `sub` (the Okta user id) to a local subject and issues an `at+jwt` whose `act.sub` is the Okta org URL.

What Okta sent in the tested run: header `typ: oauth-id-jag+jwt`, `alg: RS256`; claims `iss`, `sub`, `aud` (a string, Authplane's issuer), `client_id`, `scope`, `jti`, `iat`, `exp`, `email`, `act`, `sub_profile`. No `resource` claim, and the redemption sends no `resource` parameter, so the access token's audience is Authplane's issuer. Okta adds one more audience claim only when you fill in the optional audience field of the resource app's Cross App Access settings; Authplane does not need it.

## Prerequisites

- An Okta org with Cross App Access (AI agents) available. Okta's [agent-to-app guide](https://developer.okta.com/docs/guides/xaa-agent-to-app/main/) notes that without an Okta for AI Agents subscription these connections are limited to 250 ID-JAGs per user, per resource app, per month.
- An Okta admin API token (Security > API > Tokens) for the one step that has no console form here: the agent's connection to the resource app.
- Authplane reachable from the internet over HTTPS **at its issuer URL**: Okta fetches `<issuer>/.well-known/oauth-authorization-server` when you save the Cross App Access settings and refuses to save when it cannot. The token requests themselves can stay on a private network.
- `curl` and `jq`.

## 1. Configure Authplane

Turn XAA on and set the issuer Okta will see:

```yaml
server: { issuer: "https://auth.example.com" }
xaa: { enabled: true, token_expiry: 1h, max_assertion_age: 5m, require_resource: false, subject_mode: auto_map, jwks_cache_ttl: 1h }
```

Register the Okta org as a trusted IdP. Okta is public, so the SSRF filter is no problem here; discovery and key fetches refuse loopback and private addresses (with `jwks_uri` left out, registration of such an IdP fails with `500 internal error`, and the log names `SSRF protection`). Leave `jwks_uri` out: Okta's RFC 8414 document names no `jwks_uri`, so Authplane finds the keys through OIDC discovery.

<!-- gate1-skip: needs a running Authplane with an admin key and a real Okta org -->
```bash
# Verified against docs/reference/http-api.md#http-admin-idps-create
IDP_ID=$(curl -s -X POST "$ADMIN_URL/admin/idps" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"name\":\"okta\",\"issuer\":\"$OKTA_ORG\"}" | jq -r .id)
```

Create the client the agent will redeem ID-JAGs with, with the jwt-bearer grant and the scope Okta will grant:

<!-- gate1-skip: needs a running Authplane with an admin key -->
```bash
# Verified against docs/reference/http-api.md#http-admin-clients-create
CLIENT=$(curl -s -X POST "$ADMIN_URL/admin/clients" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"client_name":"agent","redirect_uris":[],
       "grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"],
       "token_endpoint_auth_method":"client_secret_post",
       "scope":"api.read"}')
CLIENT_ID=$(echo "$CLIENT" | jq -r .client_id)
CLIENT_SECRET=$(echo "$CLIENT" | jq -r .client_secret)   # shown once; store it with the agent
```

Allow that client to redeem Okta's ID-JAGs:

<!-- gate1-skip: needs a running Authplane with an admin key -->
```bash
# Verified against docs/reference/http-api.md#http-admin-xaa-policies-create
curl -s -X POST "$ADMIN_URL/admin/xaa/policies" \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"name\":\"okta-xaa\",\"idp_id\":\"$IDP_ID\",\"client_ids\":[\"$CLIENT_ID\"],\"scopes\":[\"api.read\"]}"
```

Keep `$CLIENT_ID`: Okta writes it into every ID-JAG's `client_id` claim (step 3 below).

## 2. Create the resource app in Okta

1. **Applications > Applications > Create App Integration**, OIDC, **Web Application**. Give it a name; the sign-in settings do not matter for XAA.
2. Open the app, tab **Machine Assignments > Callers**, **Cross-app access (XAA) > Edit**:
   - status **Enabled**;
   - **Issuer URL**: Authplane's issuer, exactly as in `server.issuer` (no trailing slash);
   - the optional audience field below it: leave empty;
   - **Scopes**: the scopes Okta may grant (here `api.read`).
   Save. Okta reads Authplane's metadata now; "Failed to save XAA configuration" means the issuer is not reachable over HTTPS from the internet.
3. Tab **Assignments**: assign the users the agent may act for. Okta refuses an ID-JAG for anyone else.

## 3. Connect the agent to the resource app

The agent is an Okta AI agent (**Directory > AI Agents**) with a linked sign-in app and a private_key_jwt key; assign the agent's users under its **User access** tab. Its connection to the resource app carries the value Okta writes into every ID-JAG's `client_id` claim. Set it to Authplane's `$CLIENT_ID`.

In the console: **Directory > AI Agents >** your agent **> Resource connections > Add resource connection**, type **Application**, pick the resource app, and enter `$CLIENT_ID` in "*agent* client ID registered in *resource app*". Leave **Resource identifier** empty. Or with the admin API (`clientIdAtResource` is the same field):

<!-- gate1-skip: needs an Okta admin API token and real Okta ids -->
```bash
curl -s -X POST "$OKTA_ORG/workload-principals/api/v1/ai-agents/$AGENT_ID/connections" \
  -H "Authorization: SSWS $OKTA_API_TOKEN" -H "Content-Type: application/json" \
  -d "{\"connectionType\":\"IDENTITY_ASSERTION_APP_INSTANCE\",
       \"appInstance\":{\"orn\":\"orn:okta:idp:$OKTA_ORG_ID:apps:oidc_client:$RESOURCE_APP_ID\"},
       \"clientIdAtResource\":\"$CLIENT_ID\",
       \"scopeCondition\":\"ALL_SCOPES\",\"scopes\":[\"*\"]}"
```

To point a connection with "allow any scope" at another Authplane client, deactivate it, delete it and create it again: in the tested run Okta refused to update it in place.

## 4. Get an ID-JAG and redeem it

The agent first signs the user in with Okta and gets an ID token (authorization code with PKCE at the org authorization server). Then it exchanges that ID token at Okta for an ID-JAG audienced to Authplane, authenticating with its private_key_jwt assertion:

<!-- gate1-skip: needs a real Okta user ID token and the agent's signed client assertion -->
```bash
ID_JAG=$(curl -s -X POST "$OKTA_ORG/oauth2/v1/token" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d requested_token_type=urn:ietf:params:oauth:token-type:id-jag \
  -d subject_token_type=urn:ietf:params:oauth:token-type:id_token \
  --data-urlencode "subject_token=$ID_TOKEN" \
  --data-urlencode "audience=$AUTHPLANE_ISSUER" \
  -d scope=api.read \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  --data-urlencode "client_assertion=$AGENT_ASSERTION" | jq -r .access_token)
```

Okta answers with `issued_token_type: urn:ietf:params:oauth:token-type:id-jag`; the ID-JAG is in `access_token` and lives 5 minutes. Redeem it at Authplane:

<!-- gate1-skip: needs a fresh ID-JAG from a real Okta org -->
```bash
# Verified against docs/reference/http-api.md#http-public-oauth-token
curl -s -X POST "$AUTHPLANE_ISSUER/oauth/token" \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  --data-urlencode "assertion=$ID_JAG" \
  -d client_id="$CLIENT_ID" --data-urlencode "client_secret=$CLIENT_SECRET" | jq '{token_type, scope, expires_in}'
# Expect: "token_type": "Bearer", "scope": "api.read"
```

The access token is an `at+jwt` from Authplane's issuer with `client_id` = `$CLIENT_ID`, `scope` = the granted scope, a `sub` mapped from the Okta user id, and `act.sub` = the Okta org URL, the delegation signal a resource server keys on.

## Run the whole check yourself

[`demo/okta-xaa-live/`](../../../demo/okta-xaa-live/README.md) automates the Authplane side and steps 1 and 4 against your Okta org, then checks the refusals as well: a replayed ID-JAG, a different client, a tampered signature, and a user Okta must not issue an ID-JAG for.

## What can go wrong

| Symptom | Cause | Fix |
|---------|-------|-----|
| Okta: "Failed to save XAA configuration" | Okta could not read `<issuer>/.well-known/oauth-authorization-server` | Make the issuer reachable over public HTTPS before saving. |
| Okta `400 invalid_target`, "Token Exchange requests must include a valid audience of the authorization server." | `audience` matches no resource app's Issuer URL | Send Authplane's issuer exactly as saved in step 2. |
| Okta `400 access_denied`, "User is not assigned to the client application." | The user is not assigned to the **resource app** (Okta says "client application" even then), or not to the agent | Assign the user to both (steps 2.3 and 3). |
| Authplane `400 invalid_grant`, audit `jwt_bearer.denied reason=untrusted_issuer` | No trusted IdP with `issuer` = the Okta org URL | Register it (step 1); use the org URL, not a custom authorization server. |
| Authplane `400 invalid_grant`, audit reason `audience` | Okta's Issuer URL differs from `server.issuer` (trailing slash, old tunnel URL) | Make them identical. |
| Authplane `400 invalid_grant`, audit reason `expired` or `invalid` | The ID-JAG is older than `xaa.max_assertion_age`, or its signature or claims do not verify | Redeem it within its 5 minutes; check the trusted IdP is the Okta org. |
| Authplane `401 invalid_client`, audit reason `client_mismatch` | The connection's `clientIdAtResource` is not the client that redeems | Recreate the connection with the right client id (step 3). |
| Authplane `400 invalid_grant`, audit reason `replay` | The same ID-JAG was redeemed twice | Get a new ID-JAG for each redemption. |
| Authplane `400 invalid_scope`, audit reason `invalid_scope` or `client_scope_empty` | The client's `scope` shares nothing with the scope Okta granted | Give the client the Okta app's scopes. |
| Authplane `403 access_denied`, audit reason `policy_denied` | No enabled XAA policy for this IdP and client covers the request | Check the policy's `client_ids` and `scopes`. |

Audit lines are in Authplane's log as `jwt_bearer.issued` and `jwt_bearer.denied reason=…`.

## No Okta org?

The public [`xaa.dev`](https://xaa.dev) playground signs ID-JAGs with Okta's stack and can redeem them at your Authplane through its "Bring your own resource" page. It is handy for a first look; register `https://idp.xaa.dev` as the trusted IdP. The steps above are the ones tested against a real Okta org.

## See also

- [Enterprise-Managed Authorization (XAA)](enterprise-managed-auth-xaa.md) — policies and subject mapping in depth.
- [JWT Bearer grant](jwt-bearer-grant.md) — the wire grant Authplane serves.
- [Okta — Validate an ID-JAG](https://developer.okta.com/docs/guides/xaa-validate-id-jag/main/)
- [Reference → Flow 13 — JWT Bearer / XAA](../../reference/flows.md)
