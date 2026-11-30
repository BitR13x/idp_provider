import { describe, expect, test } from "bun:test";
import { createIdpApp } from "../../src/app";

function buildBasicAuth(clientId: string, clientSecret: string): string {
    return `Basic ${Buffer.from(
        `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`,
        "utf8"
    ).toString("base64")}`;
}

describe("Composable HTTP Modules & createIdpApp", () => {
    test("completes full browser /oidc/authorize -> /login -> /oidc/authorize -> form /oidc/token chain (Review Focus #4)", async () => {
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
                            id: "web-client",
                            name: "Web Client",
                            secret: "sec:ret+1",
                            redirectUris: ["http://client.local/callback"],
                            allowedScopes: ["openid", "profile", "email"],
                        },
                    ]),
                    usersJson: JSON.stringify([
                        {
                            username: "jane",
                            email: "jane@workflow.local",
                            password: "super-secret-password",
                        },
                    ]),
                },
            },
        });

        try {
            const authParams = new URLSearchParams({
                client_id: "web-client",
                redirect_uri: "http://client.local/callback",
                response_type: "code",
                scope: "openid profile email",
                state: "st-99",
            });

            // 1. Unauthenticated browser hits /oidc/authorize
            const step1 = await app.handle(
                new Request(`http://localhost:5000/oidc/authorize?${authParams.toString()}`)
            );
            expect(step1.status).toBe(302);
            const loginLoc = step1.headers.get("Location")!;
            expect(loginLoc.startsWith("/login?return_to=")).toBe(true);

            // 2. Browser submits HTML form to /login?return_to=...
            const loginForm = new URLSearchParams({
                username: "jane",
                password: "super-secret-password",
            });
            const step2 = await app.handle(
                new Request(`http://localhost:5000${loginLoc}`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        Origin: "http://localhost:5000",
                    },
                    body: loginForm.toString(),
                })
            );
            expect(step2.status).toBe(302);
            const postLoginLoc = step2.headers.get("Location")!;
            expect(postLoginLoc.startsWith("/oidc/authorize?")).toBe(true);

            const setCookie = step2.headers.get("Set-Cookie")!;
            expect(setCookie).toContain("idp_session=");
            expect(setCookie.toLowerCase()).toContain("httponly");
            const sessionCookie = setCookie.split(";")[0];

            // 3. Browser follows redirect back to /oidc/authorize with session cookie
            const step3 = await app.handle(
                new Request(`http://localhost:5000${postLoginLoc}`, {
                    headers: { Cookie: sessionCookie },
                })
            );
            expect(step3.status).toBe(302);
            const callbackUrl = new URL(step3.headers.get("Location")!);
            expect(callbackUrl.origin).toBe("http://client.local");
            expect(callbackUrl.pathname).toBe("/callback");
            expect(callbackUrl.searchParams.get("state")).toBe("st-99");
            const code = callbackUrl.searchParams.get("code")!;
            expect(code).toBeString();

            // 4. Standard OIDC client posts application/x-www-form-urlencoded + Basic Auth (no api_aud!)
            const tokenBody = new URLSearchParams({
                grant_type: "authorization_code",
                code,
                redirect_uri: "http://client.local/callback",
            });
            const step4 = await app.handle(
                new Request("http://localhost:5000/oidc/token", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        Authorization: buildBasicAuth("web-client", "sec:ret+1"),
                    },
                    body: tokenBody.toString(),
                })
            );
            expect(step4.status).toBe(200);
            const tokenJson = await step4.json();
            expect(typeof tokenJson.access_token).toBe("string");
            expect(typeof tokenJson.id_token).toBe("string");
            expect(typeof tokenJson.refresh_token).toBe("string");
            expect(JSON.stringify(tokenJson)).not.toContain("hsPassword");
            expect(JSON.stringify(tokenJson)).not.toContain("passwordHash");
            expect(JSON.stringify(tokenJson)).not.toContain("sec:ret+1");

            // 5. Both JWKS paths work (Discovery & README path)
            const jwks1 = await app.handle(
                new Request("http://localhost:5000/oidc/.well-known/jwks.json")
            );
            const jwks2 = await app.handle(new Request("http://localhost:5000/oidc/jwks.json"));
            expect(jwks1.status).toBe(200);
            expect(jwks2.status).toBe(200);
            expect((await jwks2.json()).keys).toBeArray();

            // 6. Introspect & Revoke via form-urlencoded
            const introspectRes = await app.handle(
                new Request("http://localhost:5000/oidc/introspect", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        Authorization: buildBasicAuth("web-client", "sec:ret+1"),
                    },
                    body: new URLSearchParams({ token: tokenJson.refresh_token }).toString(),
                })
            );
            expect((await introspectRes.json()).active).toBe(true);

            const revokeRes = await app.handle(
                new Request("http://localhost:5000/oidc/revoke", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        Authorization: buildBasicAuth("web-client", "sec:ret+1"),
                    },
                    body: new URLSearchParams({ token: tokenJson.refresh_token }).toString(),
                })
            );
            expect(revokeRes.status).toBe(200);
        } finally {
            await container.close();
        }
    });

    test("blocks open redirects on GET /login, recovers from stale user cookies, and blocks cross-origin CSRF (Review Focus #1 & #5)", async () => {
        const { app, container } = await createIdpApp({
            config: {
                database: { type: "memory" },
                oidc: {
                    publicUrl: "http://localhost:5000",
                    keys: { ephemeral: true },
                },
                bootstrap: {
                    seedDemoClient: false,
                    usersJson: JSON.stringify([
                        {
                            username: "bob",
                            email: "bob@workflow.local",
                            password: "valid-password-123",
                        },
                    ]),
                },
            },
        });

        try {
            const bob = (await container.store.users.findByUsername("bob"))!;
            const validSession = await container.tokenService.issueSessionToken(bob);

            // Logged-in GET /login with external return_to must redirect to "/", never evil.com
            const openRedirRes = await app.handle(
                new Request("http://localhost:5000/login?return_to=https://evil.com/phish", {
                    headers: { Cookie: `idp_session=${validSession}` },
                })
            );
            expect(openRedirRes.status).toBe(302);
            expect(openRedirRes.headers.get("Location")).toBe("/");

            // Stale cookie for deleted user must render 200 HTML on GET /login (not 401!) and clear cookie
            const staleSession = await container.tokenService.issueSessionToken({
                id: "00000000-0000-0000-0000-000000000000",
                username: "ghost",
                email: "ghost@workflow.local",
                passwordHash: "none",
                createdAt: new Date(),
            });
            const staleRes = await app.handle(
                new Request("http://localhost:5000/login", {
                    headers: { Cookie: `idp_session=${staleSession}` },
                })
            );
            expect(staleRes.status).toBe(200);
            expect(staleRes.headers.get("Content-Type")).toContain("text/html");
            expect(staleRes.headers.get("Set-Cookie")).toContain("idp_session=");

            // Cross-origin POST /login blocked with 403
            const csrfRes = await app.handle(
                new Request("http://localhost:5000/login", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        Origin: "https://evil.com",
                    },
                    body: "username=bob&password=valid-password-123",
                })
            );
            expect(csrfRes.status).toBe(403);
        } finally {
            await container.close();
        }
    });

    test("enforces invite_token registration, login rate limiting, healthz, and logout endpoints", async () => {
        const { app, container } = await createIdpApp({
            config: {
                database: { type: "memory" },
                registrationMode: "invite_token",
                registerToken: "join-team-2026",
                rateLimit: { windowMs: 60_000, maxAttempts: 2 },
                oidc: {
                    publicUrl: "http://localhost:5000",
                    keys: { ephemeral: true },
                },
                bootstrap: {
                    seedDemoClient: false,
                    clientsJson: JSON.stringify([
                        {
                            id: "app-logout",
                            name: "Logout Client",
                            secret: "s1",
                            redirectUris: ["http://client.local/callback"],
                            allowedScopes: ["openid"],
                        },
                    ]),
                },
            },
        });

        try {
            // Health checks
            const healthRes = await app.handle(new Request("http://localhost:5000/healthz"));
            expect(healthRes.status).toBe(200);
            expect((await healthRes.json()).status).toBe("ok");

            const readyRes = await app.handle(new Request("http://localhost:5000/readyz"));
            expect(readyRes.status).toBe(200);

            // Registration blocked without invite token
            const badReg = await app.handle(
                new Request("http://localhost:5000/register", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        username: "newuser",
                        email: "new@workflow.local",
                        password: "strong-password-1",
                    }),
                })
            );
            expect(badReg.status).toBe(403);

            // Registration succeeds with valid invite token
            const goodReg = await app.handle(
                new Request("http://localhost:5000/register", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        username: "newuser",
                        email: "new@workflow.local",
                        password: "strong-password-1",
                        invite_token: "join-team-2026",
                    }),
                })
            );
            expect(goodReg.status).toBe(302);
            const sessionCookie = goodReg.headers.get("Set-Cookie")!.split(";")[0];

            // POST /logout clears session
            const logoutRes = await app.handle(
                new Request("http://localhost:5000/logout", {
                    method: "POST",
                    headers: { Cookie: sessionCookie },
                })
            );
            expect(logoutRes.status).toBe(302);
            expect(logoutRes.headers.get("Location")).toBe("/login");

            // GET /oidc/end_session validates post_logout_redirect_uri
            const endSessionOk = await app.handle(
                new Request(
                    "http://localhost:5000/oidc/end_session?post_logout_redirect_uri=http%3A%2F%2Fclient.local%2Flogged-out&client_id=app-logout&state=bye",
                    { headers: { Cookie: sessionCookie } }
                )
            );
            expect(endSessionOk.status).toBe(302);
            expect(endSessionOk.headers.get("Location")).toBe(
                "http://client.local/logged-out?state=bye"
            );

            const endSessionEvil = await app.handle(
                new Request(
                    "http://localhost:5000/oidc/end_session?post_logout_redirect_uri=https%3A%2F%2Fevil.com&client_id=app-logout"
                )
            );
            expect(endSessionEvil.status).toBe(302);
            expect(endSessionEvil.headers.get("Location")).toBe("/login");

            // Rate limiting on /login after maxAttempts (2)
            for (let i = 0; i < 2; i++) {
                await app.handle(
                    new Request("http://localhost:5000/login", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-Forwarded-For": "10.0.0.99",
                        },
                        body: JSON.stringify({ username: "newuser", password: "wrong" }),
                    })
                );
            }
            const limited = await app.handle(
                new Request("http://localhost:5000/login", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-Forwarded-For": "10.0.0.99",
                    },
                    body: JSON.stringify({ username: "newuser", password: "wrong" }),
                })
            );
            expect(limited.status).toBe(429);
        } finally {
            await container.close();
        }
    });
});
