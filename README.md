# Modular IDP Provider & Drop-In Workflow Auth

A lightweight, modular OpenID Connect (OIDC) & OAuth 2.0 Identity Provider built with **Bun** and **ElysiaJS**, designed to drop cleanly into existing workflows that lack authentication.

## Three Ways to Add Auth to Any Workflow

### Mode 1: Zero-Code Reverse-Proxy Sidecar (`ForwardAuth`)
Protect any internal dashboard, legacy HTTP service, or AI/ML tool **without changing a single line of upstream code** using `/auth/verify` behind Traefik, Caddy, or Nginx:

```bash
docker compose -f deploy/docker-compose.forward-auth.yml up --build
```

- Unauthenticated browser requests to `http://app.localhost:8080` automatically redirect to `/login` and return seamlessly after login (for multi-subdomain production setups such as `auth.corp.internal` + `app.corp.internal`, set `SESSION_COOKIE_DOMAIN=.corp.internal`).
- Unauthenticated API calls (`Accept: application/json` or `?mode=api`) receive `401 Unauthorized`.
- Authenticated requests (via `idp_session` cookie or `Authorization: Bearer <access_token>`) pass upstream with `X-Auth-User-Id`, `X-Auth-Client-Id`, `X-Auth-Username`, `X-Auth-Email`, and `X-Auth-Scopes` headers injected (always overwriting all five headers to prevent client header spoofing).

### Mode 2: Standalone Declarative OIDC & M2M Container
Deploy as a standard OIDC / OAuth 2.0 provider for web apps, SPAs/CLIs (PKCE `S256`), and headless workflow workers (`client_credentials`):

```bash
cp .env.example .env
docker compose up --build
```

- **Zero-touch RSA keys:** Automatically generates and persists keys in `/data/keys` (or loads `OIDC_PRIVATE_KEY` PEM from env/secrets).
- **Declarative provisioning:** Seed confidential clients, PKCE public clients, M2M bots, and initial users via `OIDC_BOOTSTRAP_FILE` (see `deploy/idp.bootstrap.example.json`) or `OIDC_CLIENTS_JSON` / `OIDC_USERS_JSON`.
- **SQLite or PostgreSQL:** Uses SQLite out-of-the-box (`SQLITE_PATH`) or switches to PostgreSQL automatically when `DATABASE_URL` is set.

### Mode 3: Embeddable Elysia Factory & Downstream `idp_provider/guard`
Mount the IDP inside an existing Bun/Elysia process with zero import side effects, or protect downstream workflow APIs in one line:

```ts
import { Elysia } from "elysia";
import { createAuthGuard } from "idp_provider/guard";

const workflowApi = new Elysia()
  .use(
    createAuthGuard({
      issuer: "http://localhost:5000/oidc",
      audience: "http://workflow-api",
      requiredScopes: ["workflow:run"],
    })
  )
  .post("/jobs/trigger", ({ auth }) => ({
    triggeredBy: auth.sub,
    scopes: auth.scopes,
  }));
```

Or run an in-memory IDP instance programmatically:

```ts
import { createIdpApp } from "idp_provider";

const { app, container } = await createIdpApp({
  config: {
    database: { type: "memory" },
    oidc: { keys: { ephemeral: true } },
  },
});
```

## Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/oidc/.well-known/openid-configuration` | OIDC Discovery 1.0 metadata |
| `GET` | `/oidc/.well-known/jwks.json` (`/oidc/jwks.json`) | Public RS256 JWKS |
| `GET` | `/oidc/authorize` | Authorization Code + PKCE (`S256`) endpoint |
| `POST` | `/oidc/token` | `authorization_code`, `refresh_token`, & `client_credentials` (`Basic` or body auth) |
| `GET` | `/oidc/userinfo` | Scope-filtered OIDC UserInfo (requires `at+jwt` Bearer token) |
| `POST` | `/oidc/introspect` | RFC 7662 Token Introspection |
| `POST` | `/oidc/revoke` | RFC 7009 Refresh Token Revocation |
| `GET\|POST` | `/oidc/end_session` | OIDC RP-Initiated Logout |
| `GET` | `/auth/verify` | Reverse-proxy ForwardAuth verification & header injection |
| `GET\|POST` | `/login`, `/register`, `POST /logout` | Interactive session UI (invite-gated or open) |
| `GET` | `/healthz`, `/readyz` | Liveness and readiness probes |

## Local Development & Testing

```bash
bun install
bun test
bun run dev
```
