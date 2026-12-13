# Authplane

[![CI](https://github.com/AuthPlane/authserver/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AuthPlane/authserver/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AuthPlane/authserver?include_prereleases&sort=semver)](https://github.com/AuthPlane/authserver/releases)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/AuthPlane/authserver)](go.mod)

### The self-hosted authorization server for the Model Context Protocol.

One Go binary. AGPL-3.0. MCP Authorization spec **2026-07-28**, end-to-end.

> **New in v0.2.0 — MCP Authorization 2026-07-28.** Client ID Metadata Documents on by default, RFC 9207 `iss` on every authorization response, Protected Resource Metadata served by the AS, `authorization_grant_profiles_supported` for Enterprise-Managed Authorization, `application_type` on registration — and DPoP, client credentials, token exchange and XAA enabled out of the box. Details and the breaking changes in the [changelog](CHANGELOG.md).
>
> **v0.2.4 is a security patch.** It closes an anonymous CPU-exhaustion denial of service through the DPoP header and token revocation (CVE-2026-116587). Upgrade, and read its [upgrade notes](CHANGELOG.md) first: request headers are capped at 32 KiB and DPoP proofs at 8 KiB, and IdP or OIDC JWKS keys AuthPlane cannot use, such as RSA keys over 4096 bits, are skipped with a warning.
>
> **v0.2.5 adds sign-in through Facebook and other plain OAuth 2.0 providers**, and Okta Cross App Access is now tested end to end. It also carries security fixes and updated dependencies. Read its [upgrade notes](CHANGELOG.md) before you upgrade.

> **AI coding agents:** read [AGENTS.md](AGENTS.md) first — it has the deterministic workflow for adding Authplane to an existing MCP server, the SDK pins per stack, and the three byte-for-byte rules that cause >90% of `invalid_token` failures. If you're an agent operating from web docs (no clone), [llms.txt](llms.txt) is the same link map in the [llmstxt.org](https://llmstxt.org/) convention.

## Why Authplane

Building an MCP server is now a one-afternoon job. Securing it isn't. You need to issue tokens, validate them, federate to your existing IdP, and let agents act on each other's behalf without losing the user behind the chain. Authplane is the one piece of infrastructure that answers all of that.

- **Spec-compliant access tokens** for any MCP server in any language — discovery, scopes, audience binding, refresh rotation, in token formats your existing resource servers already understand.
- **Federation to your existing IdP** — Google, Okta, Azure AD, Auth0, anyone OIDC-compliant. Authplane handles the OAuth side; you keep the access policy.
- **Sign in with GitHub, Facebook or any plain OAuth 2.0 provider** — no OpenID Connect needed; GitHub and Facebook are tested live against real apps. See [Sign in with a plain OAuth 2.0 provider](docs/guides/federation/oauth2.md).
- **Okta Cross App Access** — AI agents and apps that sign in with Okta get Authplane access tokens from Okta-issued ID-JAGs (Enterprise-Managed Authorization), tested end to end against a real Okta org. See [Cross App Access with Okta](docs/guides/federation/xaa-with-okta.md).
- **Agent-to-agent delegation** — one agent calls another on a user's behalf, with every hop recorded as an act-claim chain in the issued token and the audit log.
- **Upstream provider vaulting** — store GitHub / Google / Slack / Linear refresh tokens encrypted at rest and vend fresh access tokens via RFC 8693, with per-user / per-agent / per-resource consent enforced at every hop.
- **DPoP proof-of-possession** — bind tokens to a client-held key so a leaked token can't be replayed from another machine.
- **Built-in Admin UI** — React dashboard embedded in the same binary. No separate frontend, no extra container.
- **Production storage and observability** — PostgreSQL with cross-instance LISTEN/NOTIFY, OpenTelemetry traces and metrics, Prometheus, Helm chart, Vault Transit for HSM-grade signing.
- **Zero-config dev** — default SQLite, auto-generated signing keys, sensible defaults.

(Full RFC inventory at the bottom — [Standards & Specifications](#standards--specifications).)

## Quick Start

**One `docker run`. A working OAuth 2.1 + MCP authorization server in under a minute.**

```bash
export AUTHPLANE_ADMIN_API_KEY="$(openssl rand -hex 32)"
export AUTHPLANE_SESSION_SECRET="$(openssl rand -hex 32)"
echo "Save this — it's your Admin UI login: $AUTHPLANE_ADMIN_API_KEY"

docker run -p 9000:9000 -p 9001:9001 \
  -e AUTHPLANE_ADMIN_API_KEY \
  -e AUTHPLANE_SESSION_SECRET \
  -v authserver-data:/data \
  authplane/authserver:latest serve
```

Open http://localhost:9001/admin/ui/ and paste the printed API key. The public OAuth endpoints are on http://localhost:9000. Client credentials, token exchange, DPoP and CIMD are on out of the box — nothing to enable before your first MCP server can get a token.

### Next: register your first MCP server

- **Writing an MCP server from scratch?** Start at the runnable example for your language — [Python](examples/python/01-mcp-server-basic/) · [TypeScript](examples/typescript/01-mcp-server-basic/) · [Go](examples/go/01-mcp-server-basic/). Auth in 5 lines, end-to-end smoke in `make verify`.
- **Adding auth to an MCP server you already have?** The retrofit example is a runnable before/after pair — same three tools in two versions, side-by-side, with a smoke-test that proves `before` accepts anything and `after` enforces auth. [Python](examples/python/retrofit-existing-mcp-server/) · [TypeScript](examples/typescript/retrofit-existing-mcp-server/) · [Go](examples/go/retrofit-existing-mcp-server/). Or read the [**Connect an MCP Server** guide](docs/guides/integrate/connect-mcp-server.md) for the prose version.
- **Already have an MCP server running elsewhere?** To point this AS at *your* server and drive the whole OAuth flow by hand with `curl` — no SDK, no compose — see [Run the AS standalone and point it at your own MCP server](docs/guides/integrate/standalone-as-by-hand.md). It also reconciles this Quick Start's config with the `examples/` `.env` style.
- **Operator quickstart** (upstream providers, PostgreSQL, OIDC federation, Helm, multi-instance): [`docs/README.md`](docs/README.md).
- **Building from source**: [CONTRIBUTING.md](CONTRIBUTING.md).

## The Admin UI

![Authplane Admin UI](docs/images/admin-ui.webp)

Manage everything from a browser. The Admin UI is embedded in the same binary; every operation is also exposed via the [Admin REST API](docs/reference/http-api.md).

## SDKs

**Authserver is only half the story.** The MCP server on the other side still has to validate the tokens, expose the discovery endpoint, enforce scopes per tool, handle DPoP, and decode consent errors. The Authplane SDKs do all of that in **5 lines** of integration code — measured, CI-counted, in Python / TypeScript / Go alike. The full ladder (basic MCP server → calling another resource → DPoP + per-tool scopes → fronting a Broker upstream) sits between **5 and 30 lines** of auth-specific code per tier; see [`examples/`](examples/) for the numbers under each tier's banner.

Every Authplane SDK provides the same baseline:

- JWT validation against the authserver JWKS, with caching
- Scope enforcement, per route or per tool
- The Protected Resource Metadata document at `/.well-known/oauth-protected-resource/<mcp-path>` (RFC 9728, suffixed per the MCP spec)
- DPoP proof verification (RFC 9449)
- A full OAuth client — Client Credentials, RFC 8693 Token Exchange, Introspection, Revocation
- Structured `ConsentRequiredError` decoding for the upstream-provider Broker flow

Pick the language and the framework adapter that match the stack you're already on.

| Language | Repo | Integration Adapters | Docs |
|---|---|---|---|
| **Go** | [authplane/go-sdk](https://github.com/authplane/go-sdk)<br>![License](https://img.shields.io/github/license/authplane/go-sdk) | ✓ Official MCP Go SDK (`go-sdk/mcp`)<br>✓ `mark3labs/mcp-go` (`go-sdk/mark3labs`) | [README](https://github.com/authplane/go-sdk#readme) |
| **TypeScript** | [authplane/ts-sdk](https://github.com/authplane/ts-sdk)<br>![License](https://img.shields.io/github/license/authplane/ts-sdk) | ✓ Official MCP TypeScript SDK (`@authplane/mcp`)<br>✓ FastMCP (`@authplane/fastmcp`) | [README](https://github.com/authplane/ts-sdk#readme) |
| **Python** | [authplane/python-sdk](https://github.com/authplane/python-sdk)<br>![License](https://img.shields.io/github/license/authplane/python-sdk) | ✓ Official MCP Python SDK (`authplane-mcp`)<br>✓ FastMCP (`authplane-fastmcp`) | [README](https://github.com/authplane/python-sdk#readme) |
| **Java** | [authplane/java-sdk](https://github.com/authplane/java-sdk)<br>![License](https://img.shields.io/github/license/authplane/java-sdk) | ✓ Official MCP Java SDK (`authplane-mcp`)<br>✓ Spring Boot (`authplane-spring`) | [README](https://github.com/authplane/java-sdk#readme) |
| **C#** | [authplane/cs-sdk](https://github.com/authplane/cs-sdk)<br>![License](https://img.shields.io/github/license/authplane/cs-sdk) | ✓ Official MCP C# SDK on ASP.NET Core (`Authplane.Mcp`) | [README](https://github.com/authplane/cs-sdk#readme) |
| **Rust** | _ready to ship — see [ROADMAP.md](ROADMAP.md)_ | — | — |

Working examples wired against authserver live under [`examples/`](examples/) — Python / TypeScript / Go, with four tiers each (basic MCP server, calling another resource, DPoP + per-tool scopes, MCP server fronting a Broker). Each runnable example's `make verify` is exercised by `make docs-smoke` (the tier-02 agents, which need the tier-01 server, and Go tier 03 are skipped; see each `.docssmoke-skip`), and the per-tier LOC budget is CI-enforced via `tools/loccount`.

Integration walkthroughs: [Auth Client](docs/guides/integrate/sdk-auth-client.md) · [Resource Server](docs/guides/integrate/sdk-resource-server.md).

## Documentation

For advanced operations and deeper reference, the [`docs/`](docs/) tree is organized by audience:

| | |
|---|---|
| **Get started** | [Quickstart](docs/README.md) |
| **Configuration** | [Configuration Guide](docs/guides/deploy/configuration.md) · [Schema Reference](docs/reference/configuration.md) |
| **API Reference** | [HTTP API (all endpoints)](docs/reference/http-api.md) · [CLI](docs/reference/cli.md) · [Audit Events](docs/reference/audit-events.md) · [Metrics](docs/reference/metrics.md) |
| **Security** | [Threat Model](docs/concepts/threat-model.md) · [Tokens and Claims](docs/concepts/tokens-and-claims.md) · [Key Rotation](docs/guides/operate/key-rotation.md) · [DPoP](docs/concepts/dpop-and-proof-of-possession.md) |
| **Deployment** | [Docker Compose](docs/guides/deploy/docker-compose.md) · [systemd](docs/guides/deploy/systemd.md) · [Kubernetes](docs/guides/deploy/kubernetes.md) |
| **Guides** | [Connect an MCP Server](docs/guides/integrate/connect-mcp-server.md) · [Admin CLI & API](docs/guides/operate/admin-cli.md) · [OIDC Federation](docs/guides/federation/oidc.md) · [GitHub / Facebook sign-in](docs/guides/federation/oauth2.md) · [Observability](docs/guides/deploy/observability-prometheus-otel.md) |
| **Grant Types** | [Client Credentials](docs/guides/integrate/client-credentials-grant.md) · [Token Exchange](docs/guides/upstream-providers/token-exchange-grant.md) · [JWT Bearer / XAA](docs/guides/federation/jwt-bearer-grant.md) · [Enterprise-Managed Auth](docs/guides/federation/enterprise-managed-auth-xaa.md) |
| **Architecture** | [Architecture Overview](docs/concepts/architecture.md) · [Authentication Flows](docs/reference/flows.md) · [RFC Compliance](docs/reference/compliance.md) |
| **Full Index** | [Documentation Index](docs/README.md) |

## Standards & Specifications

Authplane implements the MCP Authorization specification (2026-07-28) and the OAuth 2.1 ecosystem standards behind it. ("OAuth 2.1" is an active IETF Internet-Draft, not a finalized RFC — the MCP spec itself targets it. See [Compliance](docs/reference/compliance.md) for the full picture.) Here's what each one gives you, in operator terms:

| Standard | What it provides |
|---|---|
| **MCP Authorization 2026-07-28** | The contract MCP clients and servers expect: discovery endpoints, CIMD and dynamic client registration, audience-bound tokens, `iss`-stamped authorization responses. The reason your existing MCP tooling can find and talk to authserver without custom adapters. |
| **OAuth 2.1** | The base authorization flow — authorize endpoint, token endpoint, refresh tokens, scopes. PKCE-S256 is mandatory; the older insecure flows aren't supported. |
| **PKCE (RFC 7636)** | Prevents stolen authorization codes from being redeemed. Critical for public clients (CLIs, desktop apps, mobile). |
| **DPoP (RFC 9449)** | Binds tokens to a client-held key. A leaked token can't be replayed from another machine. |
| **Resource Indicators (RFC 8707)** | Audience-binds every token to a specific resource URI. An access token for one MCP server can't be replayed against another. |
| **Protected Resource Metadata (RFC 9728)** | MCP servers advertise where their authorization server lives. Clients discover the AS automatically. |
| **Client ID Metadata Documents (CIMD)** | The MCP-native way for a client with no prior relationship to identify itself: it hosts its metadata at an HTTPS URL and uses that URL as its `client_id`. No registration round-trip, no server-side record. **Enabled by default**, and the mechanism MCP 2026-07-28 asks clients to prefer. |
| **Dynamic Client Registration (RFC 7591)** | Clients register themselves at runtime. **Deprecated by MCP 2026-07-28 in favor of CIMD**, and retained for clients that do not support CIMD yet. Three security modes: open (default), approved-redirects, admin-only — see the note below. |
| **OAuth AS Metadata (RFC 8414)** + **OIDC Discovery** | The `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration` documents every OAuth client knows how to fetch. |
| **Token Exchange (RFC 8693)** | Delegated identity — one client mints a narrower or differently-scoped token from an existing one. Powers the agent-to-agent delegation chain and the upstream-provider Broker flow. |
| **JWT Bearer (RFC 7523)** | Trusted external IdPs assert identity directly into Authplane. The foundation for Cross-App Access (XAA) and enterprise federation. |
| **JWT Access Tokens (RFC 9068)** | Default token format (`at+jwt`). Every token is a self-contained JWT your resource servers can verify offline against the JWKS. |
| **Token Introspection (RFC 7662)** | Runtime token validation endpoint for revocation-aware verification. |
| **Token Revocation (RFC 7009)** | Standard endpoint to revoke refresh tokens and their families. |

## Roadmap

What is coming after `v0.2.5`, staged by how far along it is: [ROADMAP.md](ROADMAP.md).

## A note on `dcr.mode`

`dcr.mode` defaults to `open`, which means **any unauthenticated caller can register a client**. The `client_name` it supplies is rendered on the consent screen a user is asked to trust.

That default exists for a historical reason: until recently, RFC 7591 was the only way a client with no prior relationship could obtain a `client_id`. MCP 2026-07-28 replaces that role with CIMD, which needs no registration endpoint and is enabled here by default — so **most deployments no longer need open DCR for anything**, and the server logs a warning at boot while it is active.

Clients choose a registration mechanism in this priority order, per the specification:

1. Pre-registered credentials, if the client has them
2. **CIMD**, when the AS advertises `client_id_metadata_document_supported` — which this server does
3. Dynamic Client Registration, when the AS advertises a `registration_endpoint`
4. Prompt the user

If your clients register via CIMD or are pre-provisioned, set `dcr.mode: admin_only` (or `approved_redirects`) and close the endpoint. It is left open by default only because client-side CIMD support is still arriving, and flipping it would break deployments whose clients register via DCR today.

If something here blocks your deployment, open an issue — the priority list is informed by what you're trying to ship.

## License

AGPL-3.0-or-later — see [LICENSE](LICENSE).

### Need a different licence?

We'd love to hear from you — write to [hello@authplane.ai](mailto:hello@authplane.ai) and let's find one that fits.
