# oidc

A self-hosted OpenID Connect provider for first-party apps.

[![CI](https://github.com/shcallaway/oidc/actions/workflows/ci.yml/badge.svg)](https://github.com/shcallaway/oidc/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

```text
GET /health 200 {"ok":true,"db":true,"google":false,"magicLink":true,"clients":1,"commit":"dev"}
```

```sh
sh scripts/demo.sh
```

## Install

Clone this repo and run the command above from the checkout. It needs Docker with Compose v2 and OpenSSL, but no package registry token, Google client or email account. It starts Postgres and binds the app to `127.0.0.1:8080`. The demo logs one-use sign-in links to the local container console. Never expose it publicly or forward those logs.

## Usage

- Open [localhost:8080](http://localhost:8080), enter `owner@example.com`, and open the link from `AUTH_CLIENTS_JSON=$(tr -d '\n' < clients.example.json) docker compose --env-file .env.demo logs api`. The Account page shows the signed-in address.
- Fetch `http://localhost:8080/.well-known/openid-configuration` for the issuer and authorization endpoints. The sample `example` client accepts one redirect: `http://localhost:8080/debug/callback`.
- To connect your own app, register its exact redirect URI and follow the [integration guide](docs/integration.md).

## How it works

Apps use the authorization code flow with PKCE (S256). Users sign in at the provider with Google or an email magic link; each app creates and manages its own session. Apps should link users on the issuer and the stable `sub`, not on an email address.

## Limitations

- First-party apps only. No public signup, dynamic client registration, or consent flow for third-party clients.
- Email throttling is in memory. Run a single replica unless you enforce a shared rate limit at the edge. Put HTTPS deployments behind a trusted proxy that overwrites `X-Real-IP`, and do not expose the Bun listener directly.
- The Compose file is a local demo, not a production deployment. `/debug/callback` is a sample callback, not an application session handler.

## Configuration

Copy [`.env.example`](.env.example) for a non-demo deployment. Configuration is read at startup. Back up Postgres and retain the existing auth secret when upgrading.

| Variable | Purpose |
| --- | --- |
| `PUBLIC_URL` | Required canonical HTTPS issuer origin; loopback HTTP is allowed for development. The Sign in with Sherwood deployment uses `https://oidc.sherwoodcallaway.com`. For self-hosted instances, use your own origin. |
| `AUTH_LEGACY_ORIGIN` | Optional former HTTPS origin. `/` and `/sign-in` redirect without their query; discovery, JWKS and OAuth endpoints return `410` on the former host. Configure clients with `PUBLIC_URL`, never the legacy origin. |
| `DATABASE_URL`, `BETTER_AUTH_SECRET` | Required Postgres URL and a persistent server secret of at least 32 characters. Generate the secret with `openssl rand -hex 32`. |
| `AUTH_CLIENTS_JSON` | Required JSON object. See [`clients.example.json`](clients.example.json) and the [registry guide](docs/integration.md#register-an-app). |
| `AUTH_CLIENTS_EXTRA_JSON`, `AUTH_CLIENTS_EXTRA_JSON_<NAME>` | Optional JSON objects containing only `clients`, an array of additional entries with the same schema as the primary registry. Every matching variable is merged; a duplicate client ID fails startup. |
| `AUTH_ALLOWED_EMAILS` | Required comma-separated list of global email addresses. Use one if you want a single primary account. |
| `AUTH_TAILNET_SUFFIX` | Required when the registry has tailnet nodes. Comma-separated DNS suffixes to mirror callbacks onto. |
| `CLIENT_SECRET_<ID>` | Required per confidential client; uppercase with hyphens replaced by underscores. Set the same value on the client. |
| `AUTH_BRAND`, `AUTH_SIGN_IN_HINT` | Optional page and email brand (`Sign in`) and sign-in hint. The displayed host comes from the issuer. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Optional Google OAuth credentials. Register `<PUBLIC_URL>/api/auth/callback/google` with Google. |
| `RESEND_API_KEY`, `AUTH_EMAIL_FROM` | Optional email delivery with a verified sender. Configure at least one sign-in method. |
| `JWKS_ROTATION_DAYS`, `STEP_UP_MAX_AGE_SECONDS`, `MAGIC_LINK_MAX_PER_EMAIL` | Defaults: 90 days, 600 seconds, 3 sends per 10 minutes. |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `MCPKIT_OTEL_PROPAGATE_HOSTS` | Optional Docker telemetry and explicit comma-separated destination hosts/suffixes for trace propagation. |

Use `AUTH_CLIENTS_EXTRA_JSON` to add clients without replacing `AUTH_CLIENTS_JSON`.
For example:

```json
{"clients":[{"id":"example-app","name":"Example App","type":"confidential","redirectUris":["https://app.example.com/auth/callback"]}]}
```

Set `CLIENT_SECRET_EXAMPLE_APP` separately for this confidential client. Resources
and tailnet mappings still come from the primary registry. Duplicate client IDs
(within or across registries) and invalid entries prevent startup. Leave the
variable unset or use `{"clients":[]}` when there are no additional clients.
Removing an additional client and restarting disables it without deleting it.

## Development

```sh
bun install --frozen-lockfile
bun run typecheck && bun run build && bun run check:ui && bun run check:gui
```

PRs welcome; open an issue first for large changes.

## Status

Experimental.

---

Built by [Sherwood Callaway](https://sherwoodcallaway.com). MIT licensed. [Third-party notices](licenses/) cover redistributed UI assets and telemetry.
