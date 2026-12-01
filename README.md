# IDP Provider (Modular OIDC & Workflow Auth Service)

A lightweight, customizable, and modular Identity Provider (IDP) built with **Bun** and **ElysiaJS**. This service implements standard OpenID Connect (OIDC) and OAuth 2.0 protocols to handle user authentication, registration, token management, and drop-in workflow protection.

You can read about the project concepts and background right here:
[medium.com/@bitr13x](https://medium.com/@bitr13x/everything-worth-knowing-about-identity-providers-oauth-and-openid-connect-7a720bae73b1)

## Features

- **Protocols:** OIDC 1.0 (Identity) & OAuth 2.0 / RFC 9068 (Access).
- **Flows & Grants:**
  - Authorization Code Flow with **PKCE (`S256`)** (for Web Apps, SPAs, and CLIs).
  - Refresh Token Flow with single-use rotation (for long-lived sessions).
  - Client Credentials Flow (`grant_type=client_credentials`) for headless/M2M workflow automation.
  - Token Introspection (`/oidc/introspect`), Revocation (`/oidc/revoke`), and RP-Initiated Logout (`/oidc/end_session`).
- **Drop-In Workflow Modes:**
  - **ForwardAuth Sidecar (`/auth/verify`):** Zero-code authentication behind Traefik, Caddy, or Nginx.
  - **Declarative Bootstrap:** Provision clients, scopes, and initial users via `OIDC_BOOTSTRAP_FILE` or env JSON.
  - **Embeddable Factory & Guard:** Side-effect-free `createIdpApp()` factory and `idp_provider/guard` JWT middleware.
- **Security:**
  - RS256 Token Signing (Asymmetric Keys with zero-touch auto-generation or PEM env injection).
  - RFC 9068 `at+jwt` vs `JWT` token type separation.
  - JWKS Endpoint for stateless validation (`/.well-known/jwks.json` and `/jwks.json`).
  - Argon2 Password & Client Secret Hashing with timing-safe verification.
  - Secure Session Cookies (`HttpOnly`, `SameSite=Lax`, configurable `Domain` and HTTPS-aware `Secure`).
  - Open Redirect Protection, Origin CSRF checks, Invite-Token registration gating, and sliding-window rate limiting.
- **Database:** PostgreSQL (Production via `DATABASE_URL`) / SQLite (Dev/Single-node) / In-Memory (Tests & ephemeral workflows).
- **Deployment:** Hardened multi-stage Docker image & ready-to-run Docker Compose templates.

## Tech Stack

- **Runtime:** Bun
- **Framework:** ElysiaJS
- **Database:** PostgreSQL / SQLite / TypeORM (behind a pluggable `IdentityStore` port)
- **Auth Standards:** OIDC 1.0, OAuth 2.0, PKCE (RFC 7636), JWT Access Tokens (RFC 9068), JOSE
- **Utilities:** Swagger, Argon2

## Three Ways to Add Auth to Any Workflow

### Mode 1: Zero-Code Reverse-Proxy Sidecar (`ForwardAuth`)
Protect any internal dashboard, legacy HTTP service, or AI/ML tool **without modifying upstream code** using `/auth/verify` behind Traefik, Caddy, or Nginx:

```bash
docker compose -f deploy/docker-compose.forward-auth.yml up --build
```

- Unauthenticated browser requests to `http://app.localhost:8080` automatically redirect to `/login` and return seamlessly after login (for multi-subdomain production setups such as `auth.corp.internal` + `app.corp.internal`, set `SESSION_COOKIE_DOMAIN=.corp.internal`).
- Unauthenticated API calls (`Accept: application/json` or `?mode=api`) receive `401 Unauthorized`.
- Authenticated requests (via `idp_session` cookie or `Authorization: Bearer <access_token>`) pass upstream with `X-Auth-User-Id`, `X-Auth-Client-Id`, `X-Auth-Username`, `X-Auth-Email`, and `X-Auth-Scopes` headers injected (unconditionally overwriting all five headers to prevent client spoofing).

### Mode 2: Standalone Declarative OIDC & M2M Container (Recommended)
Sets up the IDP and a PostgreSQL database automatically:

```bash
cp .env.example .env
# Set strong SESSION_SECRET and REGISTER_TOKEN in .env
docker compose up --build
```

Access the IDP at `http://localhost:5000` (and interactive Swagger docs at [http://localhost:5000/swagger](http://localhost:5000/swagger)).

- **Zero-touch RSA keys:** Automatically generates and persists keys in `/data/keys` on first boot (or loads `OIDC_PRIVATE_KEY` PEM from env/secrets — supports both PKCS#8 and PKCS#1).
- **Declarative provisioning:** Seed confidential clients, PKCE public clients, M2M bots, and initial users via `OIDC_BOOTSTRAP_FILE` (see `deploy/idp.bootstrap.example.json`) or `OIDC_CLIENTS_JSON` / `OIDC_USERS_JSON`.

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

Or create a programmatic in-memory IDP instance:

```ts
import { createIdpApp } from "idp_provider";

const { app, container } = await createIdpApp({
  config: {
    database: { type: "memory" },
    oidc: { keys: { ephemeral: true } },
  },
});
```

## Quick Start (Local Development)

### 1. Prerequisites
- [Bun](https://bun.sh/) (Runtime)
- Docker & Docker Compose (optional, for containerized deployment)

### 2. Run Locally (SQLite + Auto-Generated Keys)
```bash
bun install
bun run dev
```

RSA keys are generated automatically into `./data/keys` if not already provided via `OIDC_PRIVATE_KEY` or `OIDC_PRIVATE_KEY_PATH`.

## Configuration

Configuration is handled via `src/config/index.ts`, `.env.example`, and `docker-compose.yml`:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HOST` | `0.0.0.0` | Server bind address. |
| `PORT` | `5000` | Server port. |
| `NODE_ENV` | `development` | Environment (`development` \| `production` \| `test`). |
| `OIDC_PUBLIC_URL` | `http://localhost:5000` | External base URL of the IDP. |
| `OIDC_ISSUER` | `${OIDC_PUBLIC_URL}/oidc` | OIDC issuer URL in issued tokens and discovery metadata. |
| `DATABASE_URL` | *(unset → SQLite)* | PostgreSQL connection string (`postgres://...`). |
| `SQLITE_PATH` | `idp.sqlite` (`/data/idp.sqlite` in Docker) | SQLite database file path when `DATABASE_URL` is unset. |
| `SESSION_SECRET` | *(required in prod)* | Secret used to sign `idp_session` cookies (must be non-placeholder in production). |
| `SESSION_COOKIE_DOMAIN` | *(host-only)* | Optional cookie domain for cross-subdomain ForwardAuth (e.g. `.corp.internal`). |
| `AUTH_REGISTRATION_MODE` | `open` (dev) / `invite_token` (prod) | User registration policy (`open` \| `invite_token` \| `disabled`). |
| `REGISTER_TOKEN` | *(required in prod invite mode)* | Invite token required when `AUTH_REGISTRATION_MODE=invite_token`. |
| `OIDC_KEY_DIR` | `./data/keys` (`/data/keys` in Docker) | Directory for auto-generated/persisted RSA PEM keys. |
| `OIDC_PRIVATE_KEY` | *(unset)* | Optional inline RSA private key PEM (PKCS#8 or PKCS#1). |
| `OIDC_BOOTSTRAP_FILE` | *(unset)* | Path to declarative JSON bootstrap file for clients & users. |
| `FORWARD_AUTH_ALLOWED_HOSTS` | *(empty)* | Comma-separated upstream hostnames/wildcards allowed as ForwardAuth `return_to` targets. |

## Architecture

- **Frontends / SPAs:** Redirect users to `/oidc/authorize` (with PKCE `S256` for public clients).
- **IDP:** Authenticates user via `/login`, sets `idp_session` cookie, and redirects back with a single-use `code`.
- **Clients / Workers:** Exchange `code`, `refresh_token`, or `client_credentials` at `/oidc/token` (using `Authorization: Basic` or form/JSON body).
- **APIs / Reverse Proxies:** Validate `at+jwt` access tokens statelessly via JWKS (`idp_provider/guard`) or gate entire HTTP services via `/auth/verify`.

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/oidc/.well-known/openid-configuration` | OIDC Discovery 1.0 metadata. |
| `GET` | `/oidc/.well-known/jwks.json` | Public RS256 keys for validating tokens (also aliased at `/oidc/jwks.json`). |
| `GET` | `/oidc/authorize` | Starts login flow (Authorization Code + PKCE `S256`). |
| `POST` | `/oidc/token` | Exchanges code, refreshes tokens, or issues `client_credentials` M2M tokens. |
| `GET` | `/oidc/userinfo` | Returns scope-filtered user profile (requires `at+jwt` Bearer token). |
| `POST` | `/oidc/introspect` | RFC 7662 token introspection. |
| `POST` | `/oidc/revoke` | RFC 7009 refresh token revocation. |
| `GET\|POST` | `/oidc/end_session` | OIDC RP-Initiated Logout (`id_token_hint` & `post_logout_redirect_uri`). |
| `GET` | `/auth/verify` | Reverse-proxy ForwardAuth endpoint (`X-Auth-*` header injection). |
| `GET\|POST` | `/login` | Interactive login UI and credential authentication. |
| `GET\|POST` | `/register` | Account registration (subject to `AUTH_REGISTRATION_MODE`). |
| `POST` | `/logout` | Terminates session cookie. |
| `GET` | `/healthz`, `/readyz` | Liveness and readiness health probes. |

## API Documentation

Once the server is running, access the interactive Swagger documentation at:

**[http://localhost:5000/swagger](http://localhost:5000/swagger)**

## Testing

Run the full test suite and TypeScript typecheck:

```bash
bun x tsc --noEmit
bun test
```

## Project Structure

```text
├── src/
│   ├── config/          # Typed config loader & declarative bootstrapper
│   ├── core/            # Pure domain services (OIDC, Token, Account, Keys, Crypto, Ports)
│   ├── adapters/        # Pluggable IdentityStore adapters (In-Memory, TypeORM SQLite/Postgres)
│   ├── database/        # TypeORM entities & legacy DataSource export
│   ├── modules/         # Composable Elysia plugins (OIDC, UI, Session, ForwardAuth, Health)
│   ├── guard/           # Reusable downstream JWT/JWKS verifier (idp_provider/guard)
│   ├── app.ts           # Side-effect-free createIdpApp() factory
│   └── index.ts         # Standalone HTTP server entrypoint
├── public/              # Static assets (HTML, CSS for Login/Register)
├── deploy/              # ForwardAuth Compose template & example bootstrap JSON
├── tests/               # Unit, contract, HTTP integration, and deployment tests
├── Dockerfile           # Hardened multi-stage production image
└── docker-compose.yml   # Standalone IDP + PostgreSQL stack
```

## Default Demo Data

In development mode (`NODE_ENV !== "production"`, or when `SEED_DEMO_CLIENT=true`), the application seeds a demo client:

- **Client ID:** `demo-client`
- **Client Secret:** `demo-secret`
- **Redirect URIs:** `http://localhost:5000/callback`, `https://oauth.pstmn.io/v1/callback`
