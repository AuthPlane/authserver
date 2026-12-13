# Live check: Okta Cross App Access

This kit proves, against a real Okta org, that Authplane redeems an Okta-issued ID-JAG
(Cross App Access) and refuses the ones it must refuse. The guide it backs is
[Cross App Access with Okta](../../docs/guides/federation/xaa-with-okta.md).

It needs a machine that can reach your Okta org and run `go`, `cloudflared`, `openssl`,
`curl` and, for the PostgreSQL run, `docker`. It never prints a token, password or client
secret.

## What you need in Okta

- An AI agent (Directory > AI Agents) whose linked sign-in app is an OIDC web app with
  the authorization code grant and private_key_jwt client authentication, with the
  private key in a PEM file, and the users who may use it assigned to it.
- A test user assigned to the agent and to the resource app, and optionally a second
  user who must be refused (assigned to the agent only, or to nothing).
- A resource app and its Cross App Access settings, made after `start.sh` gives you the
  public issuer (see the guide, step 2), and the agent's connection to it, made after
  `setup` gives you Authplane's client id (guide, step 3).

## Run it

<!-- gate1-skip: needs a real Okta org, an Okta agent key and a public tunnel -->
```bash
# 1. Authplane behind a public quick tunnel (sqlite or postgres)
STATE_DIR=$PWD/okta-xaa-state demo/okta-xaa-live/start.sh sqlite
source okta-xaa-state/authplane.env

# 2. Register the Okta org, two clients and an XAA policy in Authplane
export OKTA_ORG=https://<org>.okta.com OKTA_XAA_SCOPE=<scope on the resource app>
go run ./demo/okta-xaa-live setup
#    -> set the printed client id as the agent connection's client id at the resource

# 3. The live flow and its checks
export OKTA_AGENT_CLIENT_ID=<agent client id> OKTA_AGENT_KEY_FILE=<agent key .pem> \
       OKTA_AGENT_KEY_ID=<key kid> OKTA_AGENT_REDIRECT_URI=<sign-in app redirect URI> \
       OKTA_USER_LOGIN=<test user> OKTA_USER_PASSWORD=<from your secret store> \
       OKTA_DENIED_USER_LOGIN=<refused user> OKTA_DENIED_USER_PASSWORD=<from your secret store>
go run ./demo/okta-xaa-live run

# 4. Stop everything and delete the state folder
STATE_DIR=$PWD/okta-xaa-state demo/okta-xaa-live/stop.sh
```

Load the passwords from a file you keep at mode 600 rather than typing them on the
command line.

`run` signs the test user in to Okta (authn API, then the authorization code flow with
PKCE), exchanges the ID token at Okta's org token endpoint for an ID-JAG audienced to
Authplane, and checks:

| Check | Expected |
|-------|----------|
| `okta-id-jag` | `typ` `oauth-id-jag+jwt`; `iss` the org; `aud` Authplane's issuer; `client_id` the Authplane client |
| `redeem` | HTTP 200, `scope` the Okta scope |
| `access-token-shape` | `at+jwt` from Authplane's issuer with `act` and the right `client_id` |
| `introspection` | `active: true` |
| `refuse-replay` | the same ID-JAG again: 400 `invalid_grant` |
| `refuse-wrong-client` | a second Authplane client presents a fresh ID-JAG: refused |
| `refuse-tampered` | an ID-JAG with a changed signature: 400 `invalid_grant` |
| `untampered-still-valid` | the refused copy did not spend the real one |
| `refuse-user-without-access` | Okta issues no ID-JAG for the refused user |

## Run it on PostgreSQL without a new tunnel

A quick tunnel gets a new URL on every start, and Okta's Cross App Access settings must
then be saved again. To repeat the run on PostgreSQL with the same issuer, stop only the
`authserver` process (`kill $(cat okta-xaa-state/authserver.pid)`), start a PostgreSQL
container on 127.0.0.1, change the `storage:` line of `okta-xaa-state/authserver.yaml` to
`{ driver: postgres, postgres: { dsn: "..." } }`, start the server again with the same
config and `AUTHPLANE_ENCRYPTION_KEY`, run `setup` again (move `state.json` aside first)
and point the agent connection at the new client id. `setup` needs an empty database: it registers the Okta org once and refuses to register it twice.
