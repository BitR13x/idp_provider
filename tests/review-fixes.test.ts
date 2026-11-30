import { describe, expect, test } from "bun:test";
import { YAML } from "bun";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createIdpApp } from "../src/app";
import { loadConfig } from "../src/config";
import { bootstrapIdentityStore } from "../src/config/bootstrap";
import { InMemoryIdentityStore } from "../src/adapters/memory/memory-store";
import { AccountService } from "../src/core/account.service";

const REPO_ROOT = join(import.meta.dir, "..");

function buildBasicAuth(clientId: string, clientSecret: string): string {
    return `Basic ${Buffer.from(
        `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`,
        "utf8"
    ).toString("base64")}`;
}

describe("Final Review Security & Interoperability Regression Suite", () => {
    test("review fix #1: supports SESSION_COOKIE_DOMAIN, HTTP-aware Secure cookie flag, and loop-free ForwardAuth compose routing", async () => {
        const httpProdCfg = loadConfig({
            NODE_ENV: "production",
            OIDC_PUBLIC_URL: "http://app.corp.internal:8080",
            SESSION_SECRET: "v9K3mP8xQ2wL7nR4tY6uJ1zB5cF0hG9d",
            AUTH_REGISTRATION_MODE: "disabled",
            SESSION_COOKIE_DOMAIN: ".corp.internal",
        });
        expect(httpProdCfg.oidc.cookie.secure).toBe(false);
        expect(httpProdCfg.oidc.cookie.domain).toBe(".corp.internal");

        const httpsProdCfg = loadConfig({
            NODE_ENV: "production",
            OIDC_PUBLIC_URL: "https://auth.corp.internal",
            SESSION_SECRET: "v9K3mP8xQ2wL7nR4tY6uJ1zB5cF0hG9d",
            AUTH_REGISTRATION_MODE: "disabled",
        });
        expect(httpsProdCfg.oidc.cookie.secure).toBe(true);

        const { app, container } = await createIdpApp({
            config: {
                env: "production",
                registrationMode: "disabled",
                database: { type: "memory" },
                oidc: {
                    publicUrl: "http://app.corp.internal:8080",
                    issuer: "http://app.corp.internal:8080/oidc",
                    jwt: { sessionSecret: "v9K3mP8xQ2wL7nR4tY6uJ1zB5cF0hG9d" },
                    cookie: { domain: ".corp.internal", secure: false },
                    keys: { ephemeral: true },
                },
                bootstrap: {
                    seedDemoClient: false,
                    usersJson: JSON.stringify([
                        {
                            username: "ops",
                            email: "ops@corp.internal",
                            password: "ops-secure-password",
                        },
                    ]),
                },
            },
        });

        try {
            const loginRes = await app.handle(
                new Request("http://app.corp.internal:8080/login", {
                    method: "POST",
                    headers: { "Content-Type": "application/x-www-form-urlencoded" },
                    body: "username=ops&password=ops-secure-password",
                })
            );
            expect(loginRes.status).toBe(302);
            const setCookie = loginRes.headers.get("Set-Cookie") || "";
            expect(setCookie.toLowerCase()).toContain("domain=.corp.internal");
            expect(setCookie.toLowerCase()).not.toContain("; secure");
        } finally {
            await container.close();
        }

        const fwdCompose = readFileSync(
            join(REPO_ROOT, "deploy/docker-compose.forward-auth.yml"),
            "utf8"
        );
        const parsedCompose = YAML.parse(fwdCompose) as Record<string, any>;
        const idpLabels: string[] = parsedCompose.services.idp.labels || [];
        expect(idpLabels.some((l) => l.includes("X-Auth-Client-Id"))).toBe(true);
        // Must share app.localhost via path routing (not separate auth.localhost host-only cookie trap)
        expect(idpLabels.some((l) => l.includes("Host(`app.localhost`)") && l.includes("PathPrefix"))).toBe(
            true
        );
    });

    test("review fix #2: overwrites all five X-Auth-* headers on /auth/verify and rejects Bearer tokens for deleted users", async () => {
        const { app, container } = await createIdpApp({
            config: {
                database: { type: "memory" },
                oidc: {
                    issuer: "http://localhost:5000/oidc",
                    publicUrl: "http://localhost:5000",
                    keys: { ephemeral: true },
                },
                bootstrap: {
                    seedDemoClient: false,
                    clientsJson: JSON.stringify([
                        {
                            id: "bot-client",
                            name: "Bot",
                            secret: "bot-secret-value",
                            redirectUris: [],
                            allowedScopes: ["workflow:run"],
                            grantTypes: ["client_credentials"],
                            defaultAudience: "http://workflow-api",
                        },
                    ]),
                    usersJson: JSON.stringify([
                        {
                            username: "realuser",
                            email: "real@workflow.local",
                            password: "real-password-123",
                        },
                    ]),
                },
            },
        });

        try {
            // M2M token must explicitly set empty X-Auth-Username & X-Auth-Email so proxies overwrite spoofed headers
            const m2mRes = await app.handle(
                new Request("http://localhost:5000/oidc/token", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        Authorization: buildBasicAuth("bot-client", "bot-secret-value"),
                    },
                    body: "grant_type=client_credentials&scope=workflow:run",
                })
            );
            const { access_token: m2mToken } = await m2mRes.json();

            const verifyM2m = await app.handle(
                new Request("http://localhost:5000/auth/verify", {
                    headers: {
                        Authorization: `Bearer ${m2mToken}`,
                        "X-Auth-Username": "spoofed-admin",
                        "X-Auth-Email": "spoofed@corp.local",
                    },
                })
            );
            expect(verifyM2m.status).toBe(200);
            expect(verifyM2m.headers.has("X-Auth-User-Id")).toBe(true);
            expect(verifyM2m.headers.has("X-Auth-Client-Id")).toBe(true);
            expect(verifyM2m.headers.get("X-Auth-Username")).toBe("");
            expect(verifyM2m.headers.get("X-Auth-Email")).toBe("");
            expect(verifyM2m.headers.has("X-Auth-Scopes")).toBe(true);

            // Cookie session must explicitly set X-Auth-Client-Id: ""
            const realUser = (await container.store.users.findByUsername("realuser"))!;
            const sessionToken = await container.tokenService.issueSessionToken(realUser);
            const verifyCookie = await app.handle(
                new Request("http://localhost:5000/auth/verify", {
                    headers: { Cookie: `idp_session=${sessionToken}` },
                })
            );
            expect(verifyCookie.status).toBe(200);
            expect(verifyCookie.headers.get("X-Auth-Client-Id")).toBe("");

            // Bearer token for a deleted user (sub !== clientId) must fail 401
            const ghostToken = await container.tokenService.issueAccessToken({
                sub: "00000000-0000-0000-0000-000000000000",
                clientId: "bot-client",
                scope: ["workflow:run"],
                audience: "http://workflow-api",
            });
            const verifyGhost = await app.handle(
                new Request("http://localhost:5000/auth/verify?mode=api", {
                    headers: { Authorization: `Bearer ${ghostToken}` },
                })
            );
            expect(verifyGhost.status).toBe(401);
        } finally {
            await container.close();
        }
    });

    test("review fix #3: importing src/app.ts under NODE_ENV=production without SESSION_SECRET does not throw on import", () => {
        const proc = Bun.spawnSync(
            [process.execPath, "-e", 'await import("./src/app.ts"); console.log("IMPORT_OK");'],
            {
                cwd: REPO_ROOT,
                env: {
                    PATH: process.env.PATH || "",
                    NODE_ENV: "production",
                },
            }
        );
        expect(proc.exitCode).toBe(0);
        expect(proc.stdout.toString()).toContain("IMPORT_OK");
    });

    test("review fix #4: tsc --noEmit passes with zero TypeScript errors", () => {
        const tscBin = join(REPO_ROOT, "node_modules/.bin/tsc");
        const proc = Bun.spawnSync([tscBin, "--noEmit"], {
            cwd: REPO_ROOT,
            env: process.env,
        });
        if (proc.exitCode !== 0) {
            throw new Error(
                `tsc --noEmit failed:\n${proc.stdout.toString()}\n${proc.stderr.toString()}`
            );
        }
        expect(proc.exitCode).toBe(0);
    });

    test("review fix #5: /oidc/end_session validates id_token_hint (including expired ID tokens) and rejects conflicting client_id or userinfo URL", async () => {
        const { app, container } = await createIdpApp({
            config: {
                database: { type: "memory" },
                oidc: {
                    issuer: "http://localhost:5000/oidc",
                    publicUrl: "http://localhost:5000",
                    jwt: { idTokenTtlSeconds: -30 }, // already expired ID token!
                    keys: { ephemeral: true },
                },
                bootstrap: {
                    seedDemoClient: false,
                    clientsJson: JSON.stringify([
                        {
                            id: "rp-app",
                            name: "RP App",
                            secret: "rp-secret",
                            redirectUris: ["http://rp.local/callback"],
                            allowedScopes: ["openid"],
                        },
                        {
                            id: "other-rp",
                            name: "Other RP",
                            secret: "other-secret",
                            redirectUris: ["http://other.local/callback"],
                            allowedScopes: ["openid"],
                        },
                    ]),
                    usersJson: JSON.stringify([
                        {
                            username: "logoutuser",
                            email: "logout@rp.local",
                            password: "logout-password-123",
                        },
                    ]),
                },
            },
        });

        try {
            const user = (await container.store.users.findByUsername("logoutuser"))!;
            const expiredIdToken = await container.tokenService.issueIdToken({
                user,
                clientId: "rp-app",
                scope: ["openid"],
            });

            // 1. Valid id_token_hint (even expired) without client_id redirects to RP's origin
            const okRes = await app.handle(
                new Request(
                    `http://localhost:5000/oidc/end_session?id_token_hint=${encodeURIComponent(
                        expiredIdToken
                    )}&post_logout_redirect_uri=${encodeURIComponent(
                        "http://rp.local/logged-out"
                    )}&state=st-end`
                )
            );
            expect(okRes.status).toBe(302);
            expect(okRes.headers.get("Location")).toBe("http://rp.local/logged-out?state=st-end");

            // 2. Conflicting client_id vs id_token_hint aud falls back to /login
            const conflictRes = await app.handle(
                new Request(
                    `http://localhost:5000/oidc/end_session?id_token_hint=${encodeURIComponent(
                        expiredIdToken
                    )}&client_id=other-rp&post_logout_redirect_uri=${encodeURIComponent(
                        "http://other.local/logged-out"
                    )}`
                )
            );
            expect(conflictRes.status).toBe(302);
            expect(conflictRes.headers.get("Location")).toBe("/login");

            // 3. URL with userinfo (http://evil@rp.local/logged-out) falls back to /login
            const userinfoRes = await app.handle(
                new Request(
                    `http://localhost:5000/oidc/end_session?id_token_hint=${encodeURIComponent(
                        expiredIdToken
                    )}&post_logout_redirect_uri=${encodeURIComponent(
                        "http://evil@rp.local/logged-out"
                    )}`
                )
            );
            expect(userinfoRes.status).toBe(302);
            expect(userinfoRes.headers.get("Location")).toBe("/login");
        } finally {
            await container.close();
        }
    });

    test("review fix #6: loadConfig rejects placeholder secrets in production and docker-compose.yml requires non-placeholder SESSION_SECRET", () => {
        expect(() =>
            loadConfig({
                NODE_ENV: "production",
                SESSION_SECRET: "replace-with-strong-32-char-session-secret",
                AUTH_REGISTRATION_MODE: "disabled",
            })
        ).toThrow();

        expect(() =>
            loadConfig({
                NODE_ENV: "production",
                SESSION_SECRET: "v9K3mP8xQ2wL7nR4tY6uJ1zB5cF0hG9d",
                AUTH_REGISTRATION_MODE: "invite_token",
                REGISTER_TOKEN: "change-me-invite-token",
            })
        ).toThrow();

        const composeRaw = readFileSync(join(REPO_ROOT, "docker-compose.yml"), "utf8");
        expect(composeRaw).not.toContain(":-replace-with-");
    });

    test("review fix #7: bootstrapIdentityStore throws when OIDC_BOOTSTRAP_FILE points to a missing path", async () => {
        const store = new InMemoryIdentityStore();
        const cfg = loadConfig({
            OIDC_BOOTSTRAP_FILE: "/tmp/nonexistent-idp-bootstrap-999999.json",
            SEED_DEMO_CLIENT: "false",
        });

        await expect(bootstrapIdentityStore(store, cfg)).rejects.toThrow(
            "OIDC_BOOTSTRAP_FILE does not exist"
        );
    });

    test("review fix #9a: validateReturnTo rejects URLs containing userinfo credentials or ASCII control chars", async () => {
        const store = new InMemoryIdentityStore();
        const svc = new AccountService(
            store,
            loadConfig(
                {},
                {
                    forwardAuth: { allowedHosts: ["app.internal"] },
                }
            )
        );

        expect(await svc.validateReturnTo("https://evil@app.internal/dashboard")).toBe("/");
        expect(await svc.validateReturnTo("https://user:pass@app.internal/dashboard")).toBe("/");
        expect(await svc.validateReturnTo("/safe\x07bell")).toBe("/");
    });
});
