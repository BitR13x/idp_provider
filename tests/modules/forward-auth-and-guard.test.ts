import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createIdpApp } from "../../src/app";
import { createAuthGuard, verifyBearerRequest } from "../../src/guard";

function buildBasicAuth(clientId: string, clientSecret: string): string {
    return `Basic ${Buffer.from(
        `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`,
        "utf8"
    ).toString("base64")}`;
}

describe("ForwardAuth (/auth/verify) & Downstream Guard Middleware", () => {
    test("redirects browsers safely on /auth/verify while blocking untrusted X-Forwarded-Host", async () => {
        const { app, container } = await createIdpApp({
            config: {
                database: { type: "memory" },
                forwardAuth: { allowedHosts: ["app.internal", "*.corp.local"] },
                oidc: {
                    issuer: "http://localhost:5000/oidc",
                    publicUrl: "http://localhost:5000",
                    keys: { ephemeral: true },
                },
                bootstrap: { seedDemoClient: false },
            },
        });

        try {
            const allowedRedir = await app.handle(
                new Request("http://localhost:5000/auth/verify", {
                    headers: {
                        Accept: "text/html,application/xhtml+xml",
                        "X-Forwarded-Proto": "https",
                        "X-Forwarded-Host": "app.internal",
                        "X-Forwarded-Uri": "/workflows/42?run=true",
                    },
                })
            );
            expect(allowedRedir.status).toBe(302);
            expect(allowedRedir.headers.get("Location")).toBe(
                `/login?return_to=${encodeURIComponent("https://app.internal/workflows/42?run=true")}`
            );

            // Untrusted X-Forwarded-Host must fall back to "/" in return_to
            const evilRedir = await app.handle(
                new Request("http://localhost:5000/auth/verify", {
                    headers: {
                        Accept: "text/html",
                        "X-Forwarded-Proto": "https",
                        "X-Forwarded-Host": "evil.com",
                        "X-Forwarded-Uri": "/phish",
                    },
                })
            );
            expect(evilRedir.status).toBe(302);
            expect(evilRedir.headers.get("Location")).toBe(
                `/login?return_to=${encodeURIComponent("/")}`
            );

            // API callers receive 401 JSON instead of 302 redirect (Review Focus #5)
            const apiAccept = await app.handle(
                new Request("http://localhost:5000/auth/verify", {
                    headers: { Accept: "application/json" },
                })
            );
            expect(apiAccept.status).toBe(401);
            expect((await apiAccept.json()).error).toBe("unauthorized");

            const apiMode = await app.handle(
                new Request("http://localhost:5000/auth/verify?mode=api", {
                    headers: { Accept: "text/html" },
                })
            );
            expect(apiMode.status).toBe(401);
        } finally {
            await container.close();
        }
    });

    test("injects X-Auth-* headers on /auth/verify for valid cookies and Bearer tokens and rejects id_token", async () => {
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
                            id: "wf-client",
                            name: "Workflow App",
                            secret: "wf-secret",
                            redirectUris: ["http://workflow.local/cb"],
                            allowedScopes: ["openid", "profile", "email", "api:write"],
                            defaultAudience: "http://workflow-api",
                        },
                    ]),
                    usersJson: JSON.stringify([
                        {
                            username: "claire",
                            email: "claire@workflow.local",
                            password: "claire-password-123",
                        },
                    ]),
                },
            },
        });

        try {
            const claire = (await container.store.users.findByUsername("claire"))!;
            const sessionToken = await container.tokenService.issueSessionToken(claire);

            // 1. Cookie authentication
            const cookieRes = await app.handle(
                new Request("http://localhost:5000/auth/verify", {
                    headers: { Cookie: `idp_session=${sessionToken}` },
                })
            );
            expect(cookieRes.status).toBe(200);
            expect(cookieRes.headers.get("X-Auth-User-Id")).toBe(claire.id);
            expect(cookieRes.headers.get("X-Auth-Username")).toBe("claire");
            expect(cookieRes.headers.get("X-Auth-Email")).toBe("claire@workflow.local");

            // 2. Bearer access_token authentication + scope check
            const accessToken = await container.tokenService.issueAccessToken({
                sub: claire.id,
                clientId: "wf-client",
                scope: ["openid", "api:write"],
                audience: "http://workflow-api",
            });

            const bearerOk = await app.handle(
                new Request("http://localhost:5000/auth/verify?scope=api:write", {
                    headers: { Authorization: `Bearer ${accessToken}` },
                })
            );
            expect(bearerOk.status).toBe(200);
            expect(bearerOk.headers.get("X-Auth-User-Id")).toBe(claire.id);
            expect(bearerOk.headers.get("X-Auth-Scopes")).toContain("api:write");

            const bearerMissingScope = await app.handle(
                new Request("http://localhost:5000/auth/verify?scope=admin:root", {
                    headers: { Authorization: `Bearer ${accessToken}` },
                })
            );
            expect(bearerMissingScope.status).toBe(403);

            // 3. ID token rejected on /auth/verify (Review Focus #3)
            const idToken = await container.tokenService.issueIdToken({
                user: claire,
                clientId: "wf-client",
                scope: ["openid", "email"],
            });
            const idTokenRes = await app.handle(
                new Request("http://localhost:5000/auth/verify?mode=api", {
                    headers: { Authorization: `Bearer ${idToken}` },
                })
            );
            expect(idTokenRes.status).toBe(401);
        } finally {
            await container.close();
        }
    });

    test("protects downstream workflow routes with createAuthGuard and verifyBearerRequest (M2M & user tokens)", async () => {
        const { app: idpApp, container } = await createIdpApp({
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
                            id: "m2m-bot",
                            name: "Pipeline Runner",
                            secret: "bot-secret-123",
                            redirectUris: [],
                            allowedScopes: ["workflow:run", "workflow:read"],
                            grantTypes: ["client_credentials"],
                            defaultAudience: "http://workflow-api",
                        },
                    ]),
                },
            },
        });

        try {
            // Obtain real M2M access token via POST /oidc/token
            const tokenRes = await idpApp.handle(
                new Request("http://localhost:5000/oidc/token", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        Authorization: buildBasicAuth("m2m-bot", "bot-secret-123"),
                    },
                    body: new URLSearchParams({
                        grant_type: "client_credentials",
                        scope: "workflow:run",
                    }).toString(),
                })
            );
            expect(tokenRes.status).toBe(200);
            const { access_token: m2mAccessToken } = await tokenRes.json();

            const workflowService = new Elysia()
                .use(
                    createAuthGuard({
                        issuer: "http://localhost:5000/oidc",
                        audience: "http://workflow-api",
                        requiredScopes: ["workflow:run"],
                        jwks: container.keyManager.getJWKS(),
                    })
                )
                .post("/jobs/trigger", ({ auth }) => ({
                    triggeredBy: auth.sub,
                    clientId: auth.clientId,
                    scopes: auth.scopes,
                }));

            // 1. Missing token -> 401
            const unauth = await workflowService.handle(
                new Request("http://workflow-api/jobs/trigger", { method: "POST" })
            );
            expect(unauth.status).toBe(401);

            // 2. ID token confusion -> 401 (Review Focus #3)
            const fakeIdToken = await container.tokenService.issueIdToken({
                user: {
                    id: "u-1",
                    username: "u1",
                    email: "u1@local.test",
                    passwordHash: "x",
                    createdAt: new Date(),
                },
                clientId: "m2m-bot",
                scope: ["openid"],
            });
            const idConfusion = await workflowService.handle(
                new Request("http://workflow-api/jobs/trigger", {
                    method: "POST",
                    headers: { Authorization: `Bearer ${fakeIdToken}` },
                })
            );
            expect(idConfusion.status).toBe(401);

            // 3. Insufficient scope -> 403
            const readOnlyToken = await container.tokenService.issueAccessToken({
                sub: "m2m-bot",
                clientId: "m2m-bot",
                scope: ["workflow:read"],
                audience: "http://workflow-api",
            });
            const forbidden = await workflowService.handle(
                new Request("http://workflow-api/jobs/trigger", {
                    method: "POST",
                    headers: { Authorization: `Bearer ${readOnlyToken}` },
                })
            );
            expect(forbidden.status).toBe(403);

            // 4. Valid M2M token with required scope -> 200
            const okRes = await workflowService.handle(
                new Request("http://workflow-api/jobs/trigger", {
                    method: "POST",
                    headers: { Authorization: `Bearer ${m2mAccessToken}` },
                })
            );
            expect(okRes.status).toBe(200);
            expect(await okRes.json()).toEqual({
                triggeredBy: "m2m-bot",
                clientId: "m2m-bot",
                scopes: ["workflow:run"],
            });

            // Direct Fetch helper verification
            const principal = await verifyBearerRequest(
                new Request("http://workflow-api/jobs/trigger", {
                    headers: { Authorization: `Bearer ${m2mAccessToken}` },
                }),
                {
                    issuer: "http://localhost:5000/oidc",
                    audience: "http://workflow-api",
                    requiredScopes: ["workflow:run"],
                    jwks: container.keyManager.getJWKS(),
                }
            );
            expect(principal.sub).toBe("m2m-bot");
        } finally {
            await container.close();
        }
    });
});
