# Modular IDP Provider & Workflow Auth Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refactor `idp_provider` into a secure, OIDC-compliant, modular authentication engine supporting ForwardAuth reverse-proxy gating, zero-touch declarative container deployment, and embeddable Elysia/Fetch middleware.

**Architecture:** Extract pure domain services (`KeyManager`, `TokenService`, `AccountService`, `OidcService`) behind a pluggable `IdentityStore` port with both in-memory and unified SQLite/PostgreSQL TypeORM adapters. Expose composable Elysia plugins (`ui`, `oidc`, `forward-auth`, `health`) via a side-effect-free `createIdpApp()` factory plus a standalone `src/guard/` verifier for downstream workflow services.

**Tech Stack:** Bun (`1.3+`), TypeScript 5, ElysiaJS (`^1.4.19`), `jose` (`^6.1.3`), `argon2` (`^0.44.0`), TypeORM (`^0.3.28` with `sqlite3` & `pg`).

**Spec:** `docs/superpowers/specs/2026-11-30-modular-idp-design.md`

## Global Constraints

- **Bun CLI Path:** On this host, `bun` lives at `/home/kali/.local/share/kiro-cli/bun`. Always prefix shell verification commands with `export PATH="/home/kali/.local/share/kiro-cli:$PATH"` (and run `bun install --frozen-lockfile` once if `node_modules` is absent in the working tree).
- **Zero New Mandatory Dependencies:** Use only packages already in `package.json` plus Node/Bun built-ins (`node:crypto`, `node:fs`, `node:path`).
- **No Leaked Secrets:** Never return `passwordHash`, `hsPassword`, `secret`, or `secretHash` in any HTTP response or serialized token object; `refresh_token` in `/oidc/token` responses must always be an opaque string ID.
- **Token Type Separation:** Access tokens MUST set JWT header `typ: "at+jwt"` and space-delimited `scope` claim; ID tokens MUST set `typ: "JWT"`. `/oidc/userinfo`, `/auth/verify` (Bearer mode), and `src/guard` MUST reject tokens whose `typ !== "at+jwt"`.
- **Production Guardrails:** When `NODE_ENV === "production"`, `loadConfig()` MUST throw if `SESSION_SECRET` is unset or equals `"dev-session-secret-change-me"`, MUST default `registrationMode` to `"invite_token"` (requiring `REGISTER_TOKEN`), and MUST default `bootstrap.seedDemoClient` to `false`.
- **Backwards-Compatible Entrypoint:** `src/index.ts` remains the runnable server entrypoint (`bun run src/index.ts`), guarded by `if (import.meta.main)` so importing from `src/` never triggers side-effect DB connections or port binding.

## Review Focus

1. **Off-origin & protocol-relative open redirects (`//evil.com`, `/\evil.com`, `http://localhost:5000.evil.com/oidc/authorize`)** on `GET /login`, `POST /login`, `POST /register`, and `GET /auth/verify` — must fall back to `"/"` unless matching a safe relative path, exact same-origin `/oidc/authorize` URL, or exact registered client `redirect_uri` *(tested in Task 3 & Task 5)*.
2. **Authorization code replay, cross-client code swap, and `redirect_uri` mismatch/omission** on `POST /oidc/token` — must consume the code atomically on first read and reject mismatches with `400 { error: "invalid_grant" }` *(tested in Task 4)*.
3. **Token type confusion (`id_token` presented as Bearer `access_token`)** on `/oidc/userinfo`, `/auth/verify`, and `verifyBearerRequest` — must fail with `401 { error: "invalid_token" }` because `typ` is `"JWT"` instead of `"at+jwt"` *(tested in Task 4 & Task 6)*.
4. **Form-encoded `/oidc/token` requests & RFC 6749 URL-encoded `Authorization: Basic` credentials** (e.g., secrets containing `:` or `+` encoded via `encodeURIComponent`) without proprietary `api_aud` — must authenticate cleanly and return a string `refresh_token` *(tested in Task 5)*.
5. **Stale `idp_session` cookie for a deleted user + ForwardAuth API vs Browser negotiation** — `GET /login` must clear the cookie and render `200` login HTML instead of locking out with `401`; `GET /auth/verify` must return `401` JSON when `Accept: application/json` or `?mode=api` is sent, and `302` redirect to `/login?return_to=...` for browser navigation *(tested in Task 5 & Task 6)*.

---

### Task 1: Typed Config, Crypto Primitives & KeyManager

**Files:**
- Create: `src/core/crypto.ts`
- Create: `src/core/keys.ts`
- Modify: `src/config/index.ts`
- Modify: `src/utils/keys.ts`
- Test: `tests/core/config-keys-crypto.test.ts`

**Interfaces:**
- Consumes: `jose`, `argon2`, `node:crypto`, `node:fs`, `node:path`
- Produces:
  - `src/config/index.ts`:
    - `export type RegistrationMode = "open" | "invite_token" | "disabled"`
    - `export type DatabaseType = "sqlite" | "postgres" | "memory"`
    - `export type GrantType = "authorization_code" | "refresh_token" | "client_credentials"`
    - `export type DeepPartial<T> = { [K in keyof T]?: T[K] extends object ? DeepPartial<T[K]> : T[K] }`
    - `export interface IdpConfig` (fields: `env`, `host`, `port`, `registrationMode`, `registerToken`, `forwardAuth: { allowedHosts: string[] }`, `database: { type, url?, sqlitePath, host, port, username, password, database, synchronize, logging }`, `oidc: { issuer, publicUrl, jwt: { accessTokenTtlSeconds, idTokenTtlSeconds, refreshTokenTtlSeconds, sessionTtlSeconds, kid, sessionSecret }, keys: { privateKeyPem?, publicKeyPem?, privateKeyPath?, publicKeyPath?, keyDir, ephemeral } }`, `bootstrap: { filePath?, clientsJson?, usersJson?, seedDemoClient, demoClientId, demoClientSecret }`, `rateLimit: { windowMs, maxAttempts }`)
    - `export function loadConfig(env?: Record<string, string | undefined>, overrides?: DeepPartial<IdpConfig>): IdpConfig`
    - `export const config: IdpConfig` (default instance for legacy callers)
  - `src/core/crypto.ts`:
    - `export function hashSecret(plain: string): Promise<string>`
    - `export function verifySecret(hash: string, plain: string): Promise<boolean>`
    - `export function verifySecretTimingSafe(hash: string | undefined, plain: string): Promise<boolean>`
    - `export function constantTimeEqual(a: string, b: string): boolean`
    - `export function computePkceS256Challenge(verifier: string): string`
    - `export function verifyPkceS256(verifier: string, expectedChallenge: string): boolean`
  - `src/core/keys.ts`:
    - `export class KeyManager` with `initialize(): Promise<void>`, `isInitialized(): boolean`, `getSigningKey(): { privateKey: jose.KeyLike | jose.KeyObject; kid: string; alg: "RS256" }`, `getVerificationKey(kid?: string): Promise<jose.KeyLike | jose.KeyObject>`, `getJWKS(): { keys: jose.JWK[] }`

- [ ] **Step 1: Ensure dependencies are installed & write the failing test in `tests/core/config-keys-crypto.test.ts`**

Run `bun install --frozen-lockfile` if `node_modules` is missing. Create `tests/core/config-keys-crypto.test.ts` testing:
1. `loadConfig({ PORT: "6001", HOST: "127.0.0.1", DATABASE_URL: "postgres://u:p@db:5432/idp" })` parses `port: 6001`, `host: "127.0.0.1"`, `database.type === "postgres"`.
2. `loadConfig({ NODE_ENV: "production" })` throws `"SESSION_SECRET must be set in production"`, while `loadConfig({ NODE_ENV: "production", SESSION_SECRET: "strong-secret-value-123456" })` sets `registrationMode === "invite_token"` and `bootstrap.seedDemoClient === false`.
3. `KeyManager` with `{ ephemeral: true, keyDir: "/tmp/unused", kid: "k1" }` auto-generates an RSA-2048 keypair in memory and returns a JWKS with `kid: "k1"`, `alg: "RS256"`, `use: "sig"`.
4. `KeyManager` imports both PKCS#8 (`BEGIN PRIVATE KEY`) and PKCS#1 (`BEGIN RSA PRIVATE KEY` generated via `crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })` exported as `type: "pkcs1"`) PEM strings.
5. `KeyManager` with `{ ephemeral: false, keyDir: tempDir, kid: "persisted-kid" }` generates `private.pem` & `public.pem` on first `initialize()` and reloads the identical modulus `n` on a second `KeyManager` instance.
6. `computePkceS256Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")` equals RFC 7636 Appendix B value `"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"`, and `verifyPkceS256` returns `true` for matching and `false` for wrong verifiers.
7. `verifySecretTimingSafe(undefined, "password")` returns `false` without throwing.

- [ ] **Step 2: Run test to verify it fails**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/core/config-keys-crypto.test.ts`
Expected: FAIL (cannot find `../../src/core/crypto` / `../../src/core/keys` / `loadConfig`).

- [ ] **Step 3: Implement `src/config/index.ts`, `src/core/crypto.ts`, `src/core/keys.ts`, and update `src/utils/keys.ts`**

- In `src/config/index.ts`: parse `PORT` (`5000`), `HOST` (`"0.0.0.0"`), `FORWARD_AUTH_ALLOWED_HOSTS` (comma-separated hostnames/wildcards into `forwardAuth.allowedHosts`, default `[]`), `DATABASE_URL` / `DB_TYPE` (infer `"postgres"` if `DATABASE_URL` starts with `postgres`, `"memory"` if `DB_TYPE === "memory"`, else `"sqlite"` at `SQLITE_PATH || "idp.sqlite"`), `AUTH_REGISTRATION_MODE`, `OIDC_KEY_DIR` (`"./data/keys"`), `OIDC_PRIVATE_KEY`, `OIDC_PUBLIC_KEY`, `OIDC_PRIVATE_KEY_PATH`, `OIDC_PUBLIC_KEY_PATH`, `OIDC_BOOTSTRAP_FILE`, `OIDC_CLIENTS_JSON`, `OIDC_USERS_JSON`, and TTL defaults (`accessTokenTtlSeconds: 7200`, `idTokenTtlSeconds: 3600`, `refreshTokenTtlSeconds: 2592000`, `sessionTtlSeconds: 86400`). Keep legacy properties (`config.oidc.jwt.accessTokenExpiration = "2h"`, `config.demo`, etc.) or getter aliases only if existing untouched files temporarily import them until Task 5.
- In `src/core/crypto.ts`: use `node:crypto` `timingSafeEqual` (comparing SHA-256 digests when byte lengths differ so length leaks are avoided for fixed-domain tokens), precompute one Argon2 dummy hash lazily for `verifySecretTimingSafe(undefined, plain)`, and implement SHA-256 base64url encoding for `computePkceS256Challenge`.
- In `src/core/keys.ts`: normalize any PEM (PKCS#1 or PKCS#8) via `node:crypto` `createPrivateKey(pem)` / `createPublicKey(privateKeyObj)`. Resolution order in `initialize()`: (1) `privateKeyPem`, (2) `privateKeyPath` (or legacy `src/config/private.pem` if present and no `keyDir` file exists), (3) `ephemeral: true` in-memory `generateKeyPairSync("rsa", { modulusLength: 2048 })`, (4) read or auto-generate & write `private.pem` (`0o600`) and `public.pem` inside `keyDir`. Update `src/utils/keys.ts` to delegate to a default `KeyManager` so existing `tests/oidc.test.ts` continues compiling.

- [ ] **Step 4: Run test and full suite to verify GREEN**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/core/config-keys-crypto.test.ts`
Expected: PASS (0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/config/index.ts src/core/crypto.ts src/core/keys.ts src/utils/keys.ts tests/core/config-keys-crypto.test.ts
git commit -m "feat(core): add typed config loader, PKCE/timing-safe crypto, and auto-generating KeyManager"
```

---

### Task 2: IdentityStore Port, In-Memory Store, Unified TypeORM Adapter & Declarative Bootstrap

**Files:**
- Create: `src/core/ports.ts`
- Create: `src/adapters/memory/memory-store.ts`
- Create: `src/adapters/typeorm/datasource.ts`
- Create: `src/adapters/typeorm/typeorm-store.ts`
- Create: `src/config/bootstrap.ts`
- Modify: `src/database/entities/User.ts`
- Modify: `src/database/entities/Client.ts`
- Modify: `src/database/entities/AuthCode.ts`
- Modify: `src/database/entities/RefreshToken.ts`
- Modify: `src/database/ormconfig.ts`
- Test: `tests/adapters/identity-store.test.ts`

**Interfaces:**
- Consumes: `IdpConfig`, `GrantType` from `src/config/index.ts`; `hashSecret` from `src/core/crypto.ts`
- Produces:
  - `src/core/ports.ts`:
    - `export interface UserRecord { id: string; username: string; email: string; passwordHash: string; createdAt: Date }`
    - `export interface ClientRecord { id: string; name: string; secretHash?: string; isPublic: boolean; redirectUris: string[]; allowedScopes: string[]; grantTypes: GrantType[]; defaultAudience?: string }`
    - `export interface AuthCodeRecord { code: string; userId: string; clientId: string; redirectUri: string; scope: string[]; nonce?: string; codeChallenge?: string; codeChallengeMethod?: "S256"; expiresAt: Date }`
    - `export interface RefreshTokenRecord { id: string; userId: string; clientId: string; scope: string[]; audience: string; expiresAt: Date }`
    - `export interface IdentityStore` (`users`, `clients`, `authCodes`, `refreshTokens`, `ping(): Promise<boolean>`)
  - `src/adapters/memory/memory-store.ts`: `export class InMemoryIdentityStore implements IdentityStore`
  - `src/adapters/typeorm/datasource.ts`: `export function createDataSource(dbConfig: IdpConfig["database"]): DataSource`
  - `src/adapters/typeorm/typeorm-store.ts`: `export class TypeOrmIdentityStore implements IdentityStore`
  - `src/config/bootstrap.ts`: `export function bootstrapIdentityStore(store: IdentityStore, config: IdpConfig): Promise<{ clientsSeeded: number; usersSeeded: number }>`

- [ ] **Step 1: Write the failing contract test suite in `tests/adapters/identity-store.test.ts`**

Run the exact same contract suite against BOTH `new InMemoryIdentityStore()` and `new TypeOrmIdentityStore(sqliteMemoryDataSource)` (`sqlitePath: ":memory:"`):
1. `users.create` normalizes email, enforces unique `username` and unique `email` (rejecting duplicates), and looks up via `findById`, `findByUsername`, `findByEmail`.
2. `clients.upsert` persists `secretHash`, `isPublic`, `redirectUris`, `allowedScopes`, `grantTypes`, `defaultAudience`, and `listAll()` returns updated records idempotently.
3. `authCodes.save` + `authCodes.consume(code)` returns the record on first call and `null` on second call (atomic single-use).
4. `refreshTokens.create` + `refreshTokens.consume(id)` rotates single-use, `revoke(id)` deletes active tokens, and `deleteExpired()` purges expired codes/tokens.
5. `createDataSource({ type: "postgres", url: "postgres://postgres:pw@db:5432/idp", ... })` builds a `DataSource` with `options.type === "postgres"` without connecting.
6. `bootstrapIdentityStore` seeds clients and users from `OIDC_CLIENTS_JSON`, `OIDC_USERS_JSON`, and a temp JSON `OIDC_BOOTSTRAP_FILE`, hashing plaintext `secret` / `password` with `hashSecret` and remaining idempotent on repeat runs.

- [ ] **Step 2: Run test to verify it fails**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/adapters/identity-store.test.ts`
Expected: FAIL (missing `ports.ts`, `memory-store.ts`, `typeorm-store.ts`, `bootstrap.ts`).

- [ ] **Step 3: Implement ports, entities, `InMemoryIdentityStore`, `TypeOrmIdentityStore`, `createDataSource`, and `bootstrapIdentityStore`**

- Update TypeORM entities (`User.ts`, `Client.ts`, `AuthCode.ts`, `RefreshToken.ts`):
  - `User`: `@Column({ unique: true }) email!: string`, `@CreateDateColumn() createdAt!: Date` (remove `{ type: "date" }` which broke Postgres/SQLite parity), keep `hsPassword` column mapped cleanly to `passwordHash` in `TypeOrmIdentityStore`.
  - `Client`: make `secret` nullable (`secret?: string` storing Argon2 hash for confidential clients, null for public PKCE clients), add `@Column({ default: false }) is_public!: boolean`, `@Column("simple-array", { nullable: true }) grant_types!: string[]`, `@Column({ nullable: true }) default_audience?: string`.
  - `AuthCode`: add `@Column() redirect_uri!: string`, `@Column({ nullable: true }) code_challenge?: string`, `@Column({ nullable: true }) code_challenge_method?: string`.
  - `RefreshToken`: add `@Column({ default: "" }) audience!: string`.
- Update `src/database/ormconfig.ts` to export `AppDataSource = createDataSource(config.database)`.
- In `TypeOrmIdentityStore.authCodes.consume(code)` and `refreshTokens.consume(id)`: run inside a transaction (`dataSource.transaction`) or check `delete({ code })` `affected === 1` after reading so concurrent replays cannot both succeed.
- In `bootstrapIdentityStore`: parse JSON from `config.bootstrap.filePath` (`{ clients?: [...], users?: [...] }`) plus `clientsJson` / `usersJson` env arrays, plus `demo-client` when `seedDemoClient === true`. Hash plaintext client secrets unless already prefixed with `$argon2`.

- [ ] **Step 4: Run adapter tests to verify GREEN**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/adapters/identity-store.test.ts`
Expected: PASS (all contract cases green for both Memory and SQLite TypeORM).

- [ ] **Step 5: Commit**

```bash
git add src/core/ports.ts src/adapters/ src/database/ src/config/bootstrap.ts tests/adapters/identity-store.test.ts
git commit -m "feat(adapters): add IdentityStore port, in-memory & TypeORM stores, and declarative bootstrap"
```

---

### Task 3: TokenService & AccountService (Safe Redirects, Registration Policy & Timing-Safe Auth)

**Files:**
- Create: `src/core/token.service.ts`
- Create: `src/core/account.service.ts`
- Test: `tests/core/account-token.service.test.ts`

**Interfaces:**
- Consumes: `IdentityStore`, `UserRecord` (`src/core/ports.ts`); `KeyManager` (`src/core/keys.ts`); `IdpConfig` (`src/config/index.ts`); `hashSecret`, `verifySecretTimingSafe`, `constantTimeEqual` (`src/core/crypto.ts`)
- Produces:
  - `src/core/token.service.ts`:
    - `export interface VerifiedAccessToken { sub: string; clientId: string; scope: string[]; aud: string | string[]; iss: string; exp: number; iat: number }`
    - `export interface VerifiedSessionToken { sub: string; username: string; email: string; exp: number; iat: number }`
    - `export class TokenService`:
      - `constructor(keyManager: KeyManager, config: IdpConfig)`
      - `issueAccessToken(input: { sub: string; clientId: string; scope: string[]; audience: string }): Promise<string>`
      - `issueIdToken(input: { user: UserRecord; clientId: string; scope: string[]; nonce?: string }): Promise<string>`
      - `verifyAccessToken(token: string, expectedAudience?: string): Promise<VerifiedAccessToken>`
      - `issueSessionToken(user: UserRecord): Promise<string>`
      - `verifySessionToken(token: string): Promise<VerifiedSessionToken | null>`
  - `src/core/account.service.ts`:
    - `export class AccountError extends Error { constructor(public readonly code: "REGISTRATION_DISABLED" | "INVALID_INVITE_TOKEN" | "WEAK_PASSWORD" | "INVALID_EMAIL" | "USER_EXISTS" | "INVALID_CREDENTIALS", message: string, public readonly status: number) }`
    - `export class AccountService`:
      - `constructor(store: IdentityStore, config: IdpConfig)`
      - `registerUser(input: { username: string; email: string; password: string; inviteToken?: string }): Promise<UserRecord>`
      - `authenticateUser(username: string, password: string): Promise<UserRecord | null>`
      - `validateReturnTo(returnTo: string | undefined, requestOrigin?: string): Promise<string>`

- [ ] **Step 1: Write the failing test in `tests/core/account-token.service.test.ts`**

Cover:
1. `TokenService.issueAccessToken` sets protected header `typ: "at+jwt"`, `alg: "RS256"`, `kid`, space-delimited `scope`, `client_id`, `aud`, `iss`.
2. `TokenService.issueIdToken` sets `typ: "JWT"`, `aud: clientId`, omits `email`/`name` unless `"email"` / `"profile"` scopes are present, and `verifyAccessToken(idToken)` throws because `typ !== "at+jwt"`.
3. `AccountService.registerUser` enforces `registrationMode`: throws `REGISTRATION_DISABLED` (`403`) when `"disabled"`, throws `INVALID_INVITE_TOKEN` (`403`) when `"invite_token"` and token mismatches `config.registerToken`, throws `WEAK_PASSWORD` (`400`) when `< 8` chars, throws `USER_EXISTS` (`409`) on duplicate username or case-insensitive email.
4. `AccountService.validateReturnTo` *(Review Focus #1)*:
   - Allows `"/oidc/authorize?client_id=app1&state=abc"` and same-origin `"http://localhost:5000/oidc/authorize?client_id=app1"` (converting or preserving safe target).
   - Allows exact registered client `redirectUris`.
   - Rejects `"//evil.com"`, `"/\\evil.com"`, `"https://evil.com"`, `"javascript:alert(1)"`, and origin-prefix spoof `"http://localhost:5000.evil.com/oidc/authorize"` → returns `"/"`.

- [ ] **Step 2: Run test to verify it fails**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/core/account-token.service.test.ts`
Expected: FAIL (missing `token.service.ts` and `account.service.ts`).

- [ ] **Step 3: Implement `TokenService` and `AccountService`**

- In `TokenService`: use `jose.SignJWT` / `jose.jwtVerify` with `keyManager` for RS256 OIDC tokens (`typ: "at+jwt"` for access tokens; `typ: "JWT"` for ID tokens) and HS256 (`new TextEncoder().encode(config.oidc.jwt.sessionSecret)`) with `typ: "idp+session"` and `issuer: config.oidc.issuer` for `issueSessionToken` / `verifySessionToken`.
- In `AccountService.validateReturnTo`:
  - Reject empty, control-char, `//`, or `/\` strings immediately (`return "/"`).
  - If starting with single `/`, return `url`.
  - Parse with `new URL(url)`: if `parsed.origin` equals `new URL(config.oidc.publicUrl).origin` or `requestOrigin` AND `parsed.pathname.startsWith("/oidc/authorize")`, return `${parsed.pathname}${parsed.search}`.
  - If `parsed.protocol === "http:" || parsed.protocol === "https:"` and `parsed.host` matches an entry in `config.forwardAuth.allowedHosts` (exact host match or `*.domain` suffix match on a dot boundary), return `parsed.toString()`.
  - Otherwise check if `url` exactly matches any client's `redirectUris` in `store.clients.listAll()`; if not, return `"/"`.

- [ ] **Step 4: Run test to verify GREEN**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/core/account-token.service.test.ts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/core/token.service.ts src/core/account.service.ts tests/core/account-token.service.test.ts
git commit -m "feat(core): add RFC 9068 TokenService and hardened AccountService"
```

---

### Task 4: OIDC Protocol Service (PKCE, Basic Auth, M2M `client_credentials`, Introspection & Revocation)

**Files:**
- Create: `src/core/oidc.service.ts`
- Test: `tests/core/oidc.service.test.ts`

**Interfaces:**
- Consumes: `IdentityStore`, `UserRecord` (`src/core/ports.ts`); `TokenService` (`src/core/token.service.ts`); `KeyManager` (`src/core/keys.ts`); `IdpConfig` (`src/config/index.ts`); `verifySecretTimingSafe`, `verifyPkceS256` (`src/core/crypto.ts`)
- Produces:
  - `src/core/oidc.service.ts`:
    - `export class OidcError extends Error { constructor(public readonly oauthError: string, public readonly errorDescription: string, public readonly status: number = 400) }`
    - `export interface AuthorizeInput { clientId: string; redirectUri: string; responseType?: string; scope?: string; state?: string; nonce?: string; codeChallenge?: string; codeChallengeMethod?: string; user: UserRecord | null }`
    - `export type AuthorizeResult = { type: "login_required" } | { type: "redirect"; redirectUrl: string; code: string }`
    - `export interface TokenExchangeInput { grantType?: string; clientId?: string; clientSecret?: string; basicAuthHeader?: string; code?: string; redirectUri?: string; codeVerifier?: string; refreshToken?: string; scope?: string; resource?: string; apiAud?: string }`
    - `export interface TokenResponse { access_token: string; token_type: "Bearer"; expires_in: number; scope: string; id_token?: string; refresh_token?: string }`
    - `export class OidcService` with `getDiscoveryMetadata()`, `authorize()`, `exchangeToken()`, `getUserInfo()`, `introspectToken()`, `revokeToken()`, `resolveLogoutRedirect()`

- [ ] **Step 1: Write the failing test in `tests/core/oidc.service.test.ts`**

Cover:
1. `getDiscoveryMetadata()` includes all required OIDC Discovery 1.0 + PKCE + `client_credentials` + introspection/revocation/end_session fields.
2. Confidential `authorization_code` flow with `basicAuthHeader` (and without `apiAud`) issues string `access_token`, `id_token` (only when `"openid"` in scope or default backwards-compatible behavior: include `id_token` when `"openid"` is requested or scopes empty, and always return `refresh_token` as a `string` ID, never an object!).
3. Public SPA client (`isPublic: true`) requires `codeChallenge` (`S256`) at `authorize()`, succeeds at `exchangeToken()` without `clientSecret` when valid `codeVerifier` is provided, and fails with `invalid_grant` on wrong `codeVerifier`.
4. Replay, cross-client, and `redirect_uri` mismatch checks *(Review Focus #2)*: reusing a consumed `code`, swapping `clientId`, or sending a mismatched `redirectUri` throws `OidcError("invalid_grant", ..., 400)`.
5. `grant_type: "refresh_token"` rotates the refresh token (old token becomes invalid, new string `refresh_token` returned).
6. `grant_type: "client_credentials"` issues an `at+jwt` `access_token` with `sub === client.id`, no `id_token`, and no `refresh_token`; rejects public clients (`unauthorized_client`).
7. `getUserInfo(idToken)` throws `OidcError("invalid_token", ..., 401)` *(Review Focus #3)*, whereas `getUserInfo(accessToken)` returns scope-filtered claims.
8. `introspectToken` returns `{ active: true, sub, client_id, scope, exp }` for active tokens and `{ active: false }` after `revokeToken` or expiration.

- [ ] **Step 2: Run test to verify it fails**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/core/oidc.service.test.ts`
Expected: FAIL (missing `oidc.service.ts`).

- [ ] **Step 3: Implement `src/core/oidc.service.ts`**

- Parse `basicAuthHeader` (`Authorization: Basic ...`) per RFC 6749 §2.3.1: base64-decode, split on first `:`, and `decodeURIComponent` both `clientId` and `clientSecret` (handling `+` as `%20` if form-encoded). Reject requests supplying conflicting client IDs in both header and body.
- Default `responseType` check: if `input.responseType && input.responseType !== "code"`, throw `OidcError("unsupported_response_type", "Only response_type=code is supported", 400)`.
- Default `grantType` inference for legacy callers: if `grantType` is omitted, infer `"authorization_code"` when `code` is present or `"refresh_token"` when `refreshToken` is present, otherwise require explicit `grantType`.
- Audience resolution: `input.resource || input.apiAud || client.defaultAudience || config.oidc.issuer`.
- Issue `id_token` on `authorization_code` and `refresh_token` grants (preserving compatibility with existing OIDC tests while setting `nonce` from `AuthCodeRecord`).

- [ ] **Step 4: Run test to verify GREEN**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/core/oidc.service.test.ts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/core/oidc.service.ts tests/core/oidc.service.test.ts
git commit -m "feat(oidc): implement PKCE, Basic auth, client_credentials, introspection, and revocation"
```

---

### Task 5: Composable Elysia Plugins (`session`, `ui`, `oidc`, `health`) & `createIdpApp` Factory

**Files:**
- Create: `src/modules/session.plugin.ts`
- Create: `src/modules/rate-limit.ts`
- Create: `src/modules/ui.plugin.ts`
- Create: `src/modules/oidc.plugin.ts`
- Create: `src/modules/health.plugin.ts`
- Create: `src/app.ts`
- Modify: `src/index.ts`
- Modify: `src/plugins/auth.ts`
- Modify: `src/routes/account.ts`
- Modify: `src/routes/oidc.ts`
- Modify: `public/login.html`
- Modify: `public/register.html`
- Modify: `tests/oidc.test.ts`
- Test: `tests/modules/idp-http.test.ts`

**Interfaces:**
- Consumes: `IdpConfig`, `loadConfig`, `DeepPartial` (`src/config/index.ts`); `bootstrapIdentityStore` (`src/config/bootstrap.ts`); `IdentityStore` (`src/core/ports.ts`); `InMemoryIdentityStore`, `TypeOrmIdentityStore`, `createDataSource`; `KeyManager`, `TokenService`, `AccountService`, `OidcService`
- Produces:
  - `src/app.ts`:
    - `export interface IdpContainer { config: IdpConfig; store: IdentityStore; keyManager: KeyManager; tokenService: TokenService; accountService: AccountService; oidcService: OidcService; close: () => Promise<void> }`
    - `export interface CreateIdpAppOptions { config?: DeepPartial<IdpConfig>; env?: Record<string, string | undefined>; store?: IdentityStore; keyManager?: KeyManager; enableUi?: boolean; enableOidc?: boolean; enableForwardAuth?: boolean; enableSwagger?: boolean }`
    - `export function createIdpApp(options?: CreateIdpAppOptions): Promise<{ app: Elysia; container: IdpContainer }>`

- [ ] **Step 1: Write the failing HTTP integration test suite in `tests/modules/idp-http.test.ts`**

Using `createIdpApp({ config: { database: { type: "memory" }, oidc: { keys: { ephemeral: true } } } })` (zero disk state!):
1. **End-to-end Browser OIDC Redirect Chain** (the previously broken P0 bug!): unauthenticated `GET /oidc/authorize?client_id=...` → `302 /login?return_to=%2Foidc%2Fauthorize...` → `POST /login` (`application/x-www-form-urlencoded`) → `302 /oidc/authorize?...` with `Set-Cookie: idp_session=...` → `GET /oidc/authorize` with cookie → `302 http://client.local/callback?code=...&state=...`.
2. **Standard Form-Encoded `/oidc/token` with URL-Encoded `Authorization: Basic`** *(Review Focus #4)*: `POST /oidc/token` with `Content-Type: application/x-www-form-urlencoded` (`grant_type=authorization_code&code=...&redirect_uri=...`), `Authorization: Basic` carrying a secret with `:` and `+` (`sec:ret+1`), and NO `api_aud` field → returns `200`, `typeof json.refresh_token === "string"`, and `JSON.stringify(json)` contains neither `hsPassword` nor `secret`.
3. **Open Redirect Block on `GET /login`** *(Review Focus #1)*: authenticated user requesting `GET /login?return_to=https://evil.com` receives `302` to `"/"`, never `"https://evil.com"`.
4. **Stale Cookie Recovery on `GET /login`** *(Review Focus #5)*: browser sending `idp_session` signed for a non-existent user ID to `GET /login` receives `200` HTML (`text/html`) and clears `idp_session`, never `401`.
5. **Registration Gating & Rate Limiting**: when `registrationMode: "invite_token"`, `POST /register` without valid `invite_token` redirects/returns error; exceeding `rateLimit.maxAttempts` on `POST /login` returns `429`.
6. **Health & Logout Endpoints**: `GET /healthz` and `GET /readyz` return `200 { status: "ok" }`; `POST /logout` and `GET /oidc/end_session?post_logout_redirect_uri=...&client_id=...` clear `idp_session` and redirect safely.

- [ ] **Step 2: Run test to verify it fails**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/modules/idp-http.test.ts`
Expected: FAIL (cannot find `../../src/app`).

- [ ] **Step 3: Implement `session`, `rate-limit`, `ui`, `oidc`, `health` plugins, `src/app.ts`, and `src/index.ts`**

- Resolve `public/` directory via `join(import.meta.dir, "../../public")` inside `ui.plugin.ts` & `app.ts` so mounting `createIdpApp()` works from any working directory.
- In `ui.plugin.ts`:
  - Support both `application/x-www-form-urlencoded` (redirecting on error/success for browser forms) and `application/json` (returning status/headers cleanly, while still setting `Set-Cookie: idp_session` and `302` redirect for login compatibility with `tests/oidc.test.ts`).
  - Enforce `Origin` header match when `Origin` is present on `POST /login`, `POST /register`, `POST /logout` (blocking cross-site form CSRF).
  - Support `POST /logout` (and update any UI logout action; keep `GET /oidc/end_session` for OIDC RP-initiated logout).
  - Update `public/register.html` to pass `invite_token` (shown/populated automatically when `?invite_token=` is in the URL or optional input field).
- In `oidc.plugin.ts`:
  - Serve JWKS on both `/oidc/.well-known/jwks.json` and `/oidc/jwks.json`.
  - In `/oidc/authorize`, when `!user`, compute relative `returnTo = `${url.pathname}${url.search}`` and redirect to `/login?return_to=${encodeURIComponent(returnTo)}`.
  - In `/oidc/token`, `/oidc/introspect`, and `/oidc/revoke`, accept both JSON and URL-encoded form bodies (`t.Object(..., { additionalProperties: true })` or custom body parser) and pass `headers.authorization` to `oidcService`.
- Update `src/routes/account.ts`, `src/routes/oidc.ts`, `src/plugins/auth.ts` to re-export or wrap the modular plugins cleanly, update `src/index.ts` to call `createIdpApp()` inside `if (import.meta.main)` and `app.listen({ port: container.config.port, hostname: container.config.host })`, and ensure `tests/oidc.test.ts` uses ephemeral keys / clean setup so the whole suite runs cleanly without pre-existing `.pem` files.

- [ ] **Step 4: Run new HTTP tests AND full existing test suite to verify GREEN**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test`
Expected: PASS (all suites including `tests/oidc.test.ts`, `tests/create_user.test.ts`, `tests/database.test.ts`, and `tests/modules/idp-http.test.ts` pass with 0 failures).

- [ ] **Step 5: Commit**

```bash
git add src/modules/ src/app.ts src/index.ts src/plugins/auth.ts src/routes/ public/ tests/oidc.test.ts tests/modules/idp-http.test.ts
git commit -m "feat(http): build composable Elysia plugins and side-effect-free createIdpApp factory"
```

---

### Task 6: Drop-In Workflow Accelerators — ForwardAuth Sidecar (`/auth/verify`) & Downstream `@idp/guard`

**Files:**
- Create: `src/modules/forward-auth.plugin.ts`
- Create: `src/guard/index.ts`
- Modify: `src/app.ts`
- Modify: `package.json`
- Test: `tests/modules/forward-auth-and-guard.test.ts`

**Interfaces:**
- Consumes: `IdpContainer` (`src/app.ts`); `jose`
- Produces:
  - `src/modules/forward-auth.plugin.ts`: `export function createForwardAuthPlugin(container: IdpContainer): Elysia` (wired into `createIdpApp` when `enableForwardAuth !== false`)
  - `src/guard/index.ts`:
    - `export interface GuardOptions { issuer: string; audience?: string; requiredScopes?: string[]; jwksUri?: string; jwks?: { keys: jose.JWK[] } }`
    - `export interface VerifiedPrincipal { sub: string; clientId: string; scopes: string[]; aud: string | string[]; iss: string }`
    - `export class GuardError extends Error { constructor(public readonly status: 401 | 403, public readonly code: "invalid_token" | "insufficient_scope", message: string) }`
    - `export function verifyBearerRequest(request: Request, options: GuardOptions): Promise<VerifiedPrincipal>`
    - `export function createAuthGuard(options: GuardOptions): Elysia`

- [ ] **Step 1: Write the failing test in `tests/modules/forward-auth-and-guard.test.ts`**

Cover:
1. **ForwardAuth Browser Redirect**: unauthenticated `GET /auth/verify` with `Accept: text/html`, `X-Forwarded-Proto: https`, `X-Forwarded-Host: app.internal`, `X-Forwarded-Uri: /workflows/42` (when `https://app.internal` or wildcard/configured allowed forward host is registered, or via `FORWARD_AUTH_ALLOWED_HOSTS`) returns `302` to `/login?return_to=...`. Unlisted `X-Forwarded-Host: evil.com` never redirects to `evil.com`!
2. **ForwardAuth API 401 Negotiation** *(Review Focus #5)*: unauthenticated `GET /auth/verify` with `Accept: application/json` or `?mode=api` returns `401 { error: "unauthorized" }` instead of a `302` HTML redirect.
3. **ForwardAuth Authenticated Cookie & Bearer Injection**:
   - With valid `idp_session` cookie → `200 OK` with headers `X-Auth-User-Id`, `X-Auth-Username`, `X-Auth-Email`.
   - With valid `Authorization: Bearer <access_token>` and `?scope=api:write` → `200 OK` with `X-Auth-User-Id` and `X-Auth-Scopes` when scope present, `403` when scope missing, and `401` when an `id_token` is passed as Bearer *(Review Focus #3)*.
4. **Downstream `@idp/guard` Middleware**: mount `createAuthGuard({ issuer, audience: "http://workflow-api", requiredScopes: ["workflow:run"], jwks: keyManager.getJWKS() })` on a separate bare `new Elysia().get("/run", ({ auth }) => auth)` app (simulating an unauthenticated microservice):
   - No header → `401`
   - `id_token` as Bearer → `401` *(Review Focus #3)*
   - `access_token` missing `"workflow:run"` scope → `403`
   - `access_token` with `"workflow:run"` scope (including one minted via `grant_type=client_credentials`!) → `200` with `auth.sub` and `auth.scopes`.

- [ ] **Step 2: Run test to verify it fails**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/modules/forward-auth-and-guard.test.ts`
Expected: FAIL (missing `forward-auth.plugin.ts` and `src/guard/index.ts`).

- [ ] **Step 3: Implement `createForwardAuthPlugin`, `src/guard/index.ts`, wire into `src/app.ts`, and add subpath exports in `package.json`**

- In `createForwardAuthPlugin`: reconstruct the upstream target URL from `query.rd` or `X-Forwarded-Proto` + `X-Forwarded-Host` + `X-Forwarded-Uri`, validate it via `container.accountService.validateReturnTo()`, and return `200` with `X-Auth-*` headers, `401` JSON for API callers, or `302` `/login?return_to=...` for browsers.
- In `package.json`, add `"exports": { ".": "./src/app.ts", "./guard": "./src/guard/index.ts", "./core": "./src/core/ports.ts" }` so monorepo or package consumers can `import { createAuthGuard } from "idp_provider/guard"`.

- [ ] **Step 4: Run full test suite to verify GREEN**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test`
Expected: PASS (0 failures across entire suite).

- [ ] **Step 5: Commit**

```bash
git add src/modules/forward-auth.plugin.ts src/guard/index.ts src/app.ts package.json tests/modules/forward-auth-and-guard.test.ts
git commit -m "feat(workflow): add ForwardAuth /auth/verify gateway plugin and downstream @idp/guard middleware"
```

---

### Task 7: Hardened Docker Image, Drop-In Compose Workflow Templates & Documentation

**Files:**
- Modify: `Dockerfile`
- Modify: `docker-compose.yml`
- Modify: `.dockerignore`
- Modify: `.env.example`
- Modify: `.github/workflows/ci.yml`
- Create: `deploy/idp.bootstrap.example.json`
- Create: `deploy/docker-compose.forward-auth.yml`
- Modify: `README.md`
- Test: `tests/deploy/deployment-config.test.ts`

**Interfaces:**
- Consumes: `createIdpApp`, `/healthz`, `/auth/verify`, `OIDC_BOOTSTRAP_FILE`, `DATABASE_URL`
- Produces:
  - Production-ready `Dockerfile` (copies `public/`, writable `/data` for `USER bun`, runs `bun test` without manual PEM files, exposes `5000` with `HEALTHCHECK`)
  - Fixed `docker-compose.yml` (standalone OIDC + Postgres with healthchecks and aligned ports/DB vars)
  - `deploy/docker-compose.forward-auth.yml` + `deploy/idp.bootstrap.example.json` (zero-code Traefik ForwardAuth protecting a sample unauthenticated service)

- [ ] **Step 1: Write the failing deployment configuration verification test in `tests/deploy/deployment-config.test.ts`**

Assert directly against the repository's deployment files:
1. `Dockerfile` copies `public` into the `release` stage, sets `OIDC_KEY_DIR=/data/keys`, `chown`s `/data` for `bun`, does NOT copy `src/config/private.pem` (`.dockerignore` excludes `*.pem` and `data/`), and defines a `HEALTHCHECK` targeting `/healthz`.
2. `docker-compose.yml` has `depends_on` referencing `idp_db` (not undefined `db`), maps container port `5000` (not `3000`), and passes matching `DATABASE_URL` / `POSTGRES_DB` values.
3. `deploy/idp.bootstrap.example.json` loads cleanly via `bootstrapIdentityStore(new InMemoryIdentityStore(), ...)` with >= 1 confidential client, >= 1 PKCE public client, and >= 1 M2M client.
4. `deploy/docker-compose.forward-auth.yml` defines `traefik`, `idp`, and an example protected service wired to `http://idp:5000/auth/verify`.

- [ ] **Step 2: Run test to verify it fails**

Run: `export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test tests/deploy/deployment-config.test.ts`
Expected: FAIL (`Dockerfile` missing `public` copy & `HEALTHCHECK`, `docker-compose.yml` still references `db` and `:3000`, `deploy/` files missing).

- [ ] **Step 3: Update `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.env.example`, `.github/workflows/ci.yml`, `deploy/*`, and `README.md`**

- In `.dockerignore`: add `*.pem`, `data`, `docs/superpowers`, `.superpowers`.
- In `Dockerfile`: copy `public` in `release` stage, `RUN mkdir -p /data/keys && chown -R bun:bun /data`, set `ENV NODE_ENV=production HOST=0.0.0.0 PORT=5000 SQLITE_PATH=/data/idp.sqlite OIDC_KEY_DIR=/data/keys`, add `HEALTHCHECK --interval=15s --timeout=3s CMD bun -e "fetch('http://127.0.0.1:5000/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"`.
- In `.github/workflows/ci.yml`: remove manual `openssl genrsa` steps now that `KeyManager` auto-generates keys cleanly.
- Document all 3 drop-in workflow modes in `README.md` with copy-pasteable examples (Mode 1: Traefik/Nginx ForwardAuth zero-code sidecar; Mode 2: Standalone OIDC + M2M container via `idp.bootstrap.json`; Mode 3: Embedded `createIdpApp` & `idp_provider/guard`).

- [ ] **Step 4: Run full test suite AND verify `docker build` + container smoke check**

Run:
```bash
export PATH="/home/kali/.local/share/kiro-cli:$PATH" && bun test && docker build -t idp-provider:verify .
```
Expected: All `bun test` suites PASS (0 failures) and `docker build` exits `0` (including the in-Docker `RUN bun test` step without any host `.pem` files!).

- [ ] **Step 5: Commit**

```bash
git add Dockerfile docker-compose.yml .dockerignore .env.example .github/workflows/ci.yml deploy/ README.md tests/deploy/deployment-config.test.ts
git commit -m "chore(deploy): harden Dockerfile, fix Compose, and add zero-code ForwardAuth workflow template"
```
