# Modular IDP Provider & Workflow Authentication Design Specification

## 1. Intent & Goals

Transform `idp_provider` from a tightly coupled prototype with deployment/protocol blockers into a production-safe, OIDC-compliant, modular authentication engine that can be dropped into **any workflow missing authentication** via three integration modes:

1. **Zero-Code Reverse-Proxy ForwardAuth Sidecar (`/auth/verify`):** Gate any HTTP app, dashboard, or workflow behind Traefik, Caddy, or Nginx with zero code changes to the upstream service, injecting verified `X-Auth-*` identity headers.
2. **Standalone Declarative OIDC / OAuth 2.0 Container:** Zero-touch RSA key lifecycle (env or auto-generated in `/data/keys`), `DATABASE_URL`-driven SQLite/PostgreSQL storage, declarative JSON/YAML/env client & user seeding, PKCE (`S256`), `client_secret_basic`, `client_credentials` M2M grant, token introspection (`/oidc/introspect`), and RP-initiated logout (`/oidc/end_session`).
3. **Embeddable Elysia Plugin & Downstream `@idp/guard` Middleware:** Side-effect-free `createIdpApp(options)` factory backed by pluggable storage interfaces (`ports.ts` with TypeORM and In-Memory adapters) plus a reusable 1-line `createAuthGuard()` JWKS/Bearer verifier for downstream services.

### Non-Goals & Anti-Goals
- **Non-Goals:** Full enterprise SAML 2.0 federation, WebAuthn/FIDO2 UI, or multi-tenant organization hierarchies in v1.
- **Anti-Goals:** Requiring manual `openssl` CLI steps before `bun test` or `docker compose up`; baking private keys into Docker images; requiring proprietary non-standard OIDC fields (such as mandatory `api_aud`) that break off-the-shelf OIDC clients; leaking entity internals (`hsPassword`, `secret`) in HTTP responses.

---

## 2. Constraints & Security Requirements

- **Runtime & Stack:** Bun (`1.x`) + ElysiaJS (`^1.4.19`) + `jose` (`^6.1.3`) + `argon2` (`^0.44.0`) + TypeORM (`^0.3.28` supporting both SQLite and PostgreSQL) + zero mandatory external runtime dependencies beyond `package.json`.
- **Backwards-Compatible Entrypoint:** `bun run src/index.ts` continues to start the standalone HTTP server, binding to `config.host` (`0.0.0.0` default) and `config.port` (`Number(process.env.PORT ?? 5000)`), while `src/app.ts` exports a side-effect-free `createIdpApp()` factory.
- **Key Management:** Support PEM via `OIDC_PRIVATE_KEY` / `OIDC_PUBLIC_KEY` env vars (supporting both PKCS#8 `BEGIN PRIVATE KEY` and PKCS#1 `BEGIN RSA PRIVATE KEY`), file paths (`OIDC_PRIVATE_KEY_PATH` / `OIDC_PUBLIC_KEY_PATH`), or automatic RSA-2048 generation persisted to `OIDC_KEY_DIR` (default `./data/keys`, or ephemeral in-memory when `ephemeralKeys: true` in tests). Expose keys at both `/oidc/.well-known/jwks.json` and `/oidc/jwks.json` (matching README and Discovery).
- **Production Safety:**
  - Fail fast on startup when `NODE_ENV === "production"` if `SESSION_SECRET` is missing or left at default.
  - Disable `demo-client` seeding by default when `NODE_ENV === "production"` unless `SEED_DEMO_CLIENT=true`.
  - Hash client secrets with Argon2 (or verify hashed/configured secrets via constant-time comparison when comparing pre-hashed/opaque tokens) and never serialize `hsPassword` or `secret` in API responses.
  - Registration mode controlled by `AUTH_REGISTRATION_MODE` (`"open"` | `"invite_token"` | `"disabled"`, defaulting to `"open"` in development and `"invite_token"` in production using `REGISTER_TOKEN`). Enforce minimum password length (8 chars) and unique email normalization (lowercase + trimmed).
  - Validate `return_to` across `GET /login`, `POST /login`, `GET /register`, and `POST /register`: allow relative paths (`/...` excluding `//...`), same-origin `/oidc/authorize?...` URLs matching `OIDC_PUBLIC_URL` or request origin, and registered client `redirect_uris`.
  - Protect `/login` and `/register` against brute force via in-memory sliding-window rate limiting and CSRF token/SameSite-plus-Origin verification; switch session termination to `POST /logout` and OIDC `GET|POST /oidc/end_session` (validating `post_logout_redirect_uri` + `id_token_hint`/`client_id`).
- **OIDC & OAuth 2.0 Compliance:**
  - Discovery (`/.well-known/openid-configuration`) includes `issuer`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri`, `introspection_endpoint`, `revocation_endpoint`, `end_session_endpoint`, `response_types_supported: ["code"]`, `subject_types_supported: ["public"]`, `id_token_signing_alg_values_supported: ["RS256"]`, `grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"]`, `token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"]`, `code_challenge_methods_supported: ["S256"]`, `scopes_supported: ["openid", "profile", "email", "offline_access"]`.
  - `/oidc/authorize`: Validates `client_id`, exact `redirect_uri`, `response_type === "code"`, allowed scopes, optional PKCE (`code_challenge`, `code_challenge_method === "S256"`, mandatory when client `isPublic === true`). Stores `redirect_uri`, `codeChallenge`, `codeChallengeMethod`, `scope`, and `nonce` on the authorization code record.
  - `/oidc/token`: Accepts both `application/json` and `application/x-www-form-urlencoded`; authenticates confidential clients via `Authorization: Basic` (`client_secret_basic`) or body `client_id`/`client_secret` (`client_secret_post`), and public clients (`isPublic: true`) via PKCE (`none`). Supports:
    - `grant_type=authorization_code`: Single-use code consumption, verifies `client_id`, exact `redirect_uri` match (when code was issued with one), expiry, and PKCE `S256` `code_verifier`.
    - `grant_type=refresh_token`: Single-use refresh token rotation returning opaque `refresh_token` string (`id`), never an entity object.
    - `grant_type=client_credentials`: Issues `access_token` (`typ: "at+jwt"`) for confidential M2M clients without an `id_token` or `refresh_token`.
    - Audience resolution: Optional `resource` or legacy `api_aud` parameter, falling back to client `defaultAudience` or `issuer`.
  - Token Separation: Access tokens carry header `typ: "at+jwt"`, `iss`, `sub`, `aud`, `client_id`, `scope` (space-delimited string per RFC 9068). ID tokens carry `typ: "JWT"`, `iss`, `sub`, `aud: client_id`, `nonce` (if provided), and scope-filtered profile/email claims. `/oidc/userinfo` strictly accepts `typ === "at+jwt"` with matching `issuer`, rejecting ID tokens.
  - `/oidc/introspect` (RFC 7662) & `/oidc/revoke` (RFC 7009): Authenticated client endpoints to inspect active access/refresh tokens and revoke refresh tokens.

---

## 3. Modular Architecture

- `src/config/`: Typed `IdpConfig` builder (`loadConfig(env, overrides)`) + declarative bootstrap loader (`bootstrap.ts`) supporting `OIDC_BOOTSTRAP_FILE` (JSON) or `OIDC_CLIENTS_JSON` / `OIDC_USERS_JSON` env vars to upsert clients, service accounts, and initial users idempotently.
- `src/core/`:
  - `ports.ts`: Domain models (`UserRecord`, `ClientRecord`, `AuthCodeRecord`, `RefreshTokenRecord`) and `IdentityStore` interface (`users`, `clients`, `authCodes`, `refreshTokens`).
  - `keys.ts`: `KeyManager` instance class (PEM/PKCS#1/PKCS#8 import, auto-generation to directory or memory, multi-key JWKS export, signing & verification).
  - `crypto.ts`: Argon2 password/secret hashing, PKCE `S256` challenge verification, constant-time string comparison, dummy hash timing-attack mitigation.
  - `token.service.ts`: Issues and verifies RFC 9068 access tokens (`at+jwt`), OIDC ID tokens, and session tokens.
  - `oidc.service.ts`: Pure protocol state machine (`authorize`, `exchangeToken`, `getUserInfo`, `introspect`, `revoke`).
  - `account.service.ts`: Registration policy enforcement, credential verification, safe `validateRedirect`.
- `src/adapters/`:
  - `memory/memory-store.ts`: `InMemoryIdentityStore` for fast unit/integration tests and ephemeral single-process workflows.
  - `typeorm/typeorm-store.ts` & `datasource.ts`: `TypeOrmIdentityStore` + `createDataSource(config)` supporting both `sqlite` (default `/data/idp.sqlite` or custom path) and `postgres` (`DATABASE_URL` or `DB_*` vars).
- `src/modules/`:
  - `session.plugin.ts`: Cookie session resolver (`idp_session`) that safely clears stale cookies on missing users without returning 401 on public pages.
  - `ui.plugin.ts`: Customizable `/login`, `/register`, `POST /logout` UI & form/JSON handlers with CSRF protection and rate limiting.
  - `oidc.plugin.ts`: Standard OIDC endpoints (`/oidc/.well-known/openid-configuration`, `/oidc/.well-known/jwks.json`, `/oidc/jwks.json`, `/oidc/authorize`, `/oidc/token`, `/oidc/userinfo`, `/oidc/introspect`, `/oidc/revoke`, `/oidc/end_session`).
  - `forward-auth.plugin.ts`: `GET /auth/verify` reverse-proxy ForwardAuth endpoint supporting `idp_session` cookies and `Authorization: Bearer` tokens, returning `200` with `X-Auth-User-Id`, `X-Auth-Username`, `X-Auth-Email`, `X-Auth-Scopes` headers, or `302` redirect to `/login?return_to=...` for browser navigation requests (and `401` for API/XHR or when `mode=api`).
  - `health.plugin.ts`: `GET /healthz` and `GET /readyz`.
- `src/guard/index.ts`: Standalone `createAuthGuard({ jwksUri | keyManager, issuer, audience, requiredScopes })` Elysia plugin & Fetch helper `verifyBearerRequest(request, options)` for downstream workflow services.
- `src/app.ts` & `src/index.ts`: `createIdpApp(options)` composable factory (zero side effects on import) + `src/index.ts` CLI/container entrypoint.
- `Dockerfile`, `docker-compose.yml`, & `deploy/docker-compose.forward-auth.yml`: Hardened multi-stage image (includes `public/`, writable `/data` for `USER bun`, binds `0.0.0.0:5000`, runs tests without baked keys) and ready-to-deploy Compose templates.
