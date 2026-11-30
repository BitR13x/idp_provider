import { describe, expect, test, beforeAll } from "bun:test";
import * as jose from "jose";
import { loadConfig } from "../../src/config";
import { KeyManager } from "../../src/core/keys";
import { InMemoryIdentityStore } from "../../src/adapters/memory/memory-store";
import { TokenService } from "../../src/core/token.service";
import { AccountService, AccountError } from "../../src/core/account.service";

describe("TokenService", () => {
    const cfg = loadConfig(
        {},
        {
            oidc: {
                issuer: "http://localhost:5000/oidc",
                publicUrl: "http://localhost:5000",
                keys: { ephemeral: true },
                jwt: { kid: "ts-k1", sessionSecret: "session-secret-for-tests-123456" },
            },
        }
    );
    const keyManager = new KeyManager({ ...cfg.oidc.keys, kid: cfg.oidc.jwt.kid });
    let tokenService: TokenService;

    beforeAll(async () => {
        await keyManager.initialize();
        tokenService = new TokenService(keyManager, cfg);
    });

    test("issues RFC 9068 at+jwt access tokens and verifies audience and scopes", async () => {
        const token = await tokenService.issueAccessToken({
            sub: "user-123",
            clientId: "client-abc",
            scope: ["openid", "api:read"],
            audience: "http://workflow-api",
        });

        const header = jose.decodeProtectedHeader(token);
        expect(header.typ).toBe("at+jwt");
        expect(header.alg).toBe("RS256");
        expect(header.kid).toBe("ts-k1");

        const rawPayload = jose.decodeJwt(token);
        expect(rawPayload.scope).toBe("openid api:read");
        expect(rawPayload.client_id).toBe("client-abc");

        const verified = await tokenService.verifyAccessToken(token, "http://workflow-api");
        expect(verified.sub).toBe("user-123");
        expect(verified.clientId).toBe("client-abc");
        expect(verified.scope).toEqual(["openid", "api:read"]);
        expect(verified.iss).toBe("http://localhost:5000/oidc");

        await expect(tokenService.verifyAccessToken(token, "http://wrong-aud")).rejects.toThrow();
    });

    test("filters ID token claims by scope and rejects ID tokens in verifyAccessToken", async () => {
        const user = {
            id: "u-99",
            username: "dana",
            email: "dana@example.com",
            passwordHash: "unused",
            createdAt: new Date(),
        };

        const minimalIdToken = await tokenService.issueIdToken({
            user,
            clientId: "web-app",
            scope: ["openid"],
            nonce: "nonce-xyz",
        });

        expect(jose.decodeProtectedHeader(minimalIdToken).typ).toBe("JWT");
        const minimalClaims = jose.decodeJwt(minimalIdToken);
        expect(minimalClaims.sub).toBe("u-99");
        expect(minimalClaims.aud).toBe("web-app");
        expect(minimalClaims.nonce).toBe("nonce-xyz");
        expect(minimalClaims.email).toBeUndefined();
        expect(minimalClaims.name).toBeUndefined();

        const fullIdToken = await tokenService.issueIdToken({
            user,
            clientId: "web-app",
            scope: ["openid", "profile", "email"],
        });
        const fullClaims = jose.decodeJwt(fullIdToken);
        expect(fullClaims.name).toBe("dana");
        expect(fullClaims.email).toBe("dana@example.com");
        expect(fullClaims.email_verified).toBe(true);

        // Token type confusion check (Review Focus #3)
        await expect(tokenService.verifyAccessToken(fullIdToken)).rejects.toThrow();
    });

    test("issues and verifies session tokens while rejecting tampered or access tokens", async () => {
        const user = {
            id: "u-55",
            username: "sam",
            email: "sam@example.com",
            passwordHash: "unused",
            createdAt: new Date(),
        };

        const sessionToken = await tokenService.issueSessionToken(user);
        const verified = await tokenService.verifySessionToken(sessionToken);
        expect(verified).not.toBeNull();
        expect(verified?.sub).toBe("u-55");
        expect(verified?.username).toBe("sam");

        expect(await tokenService.verifySessionToken("not-a-jwt")).toBeNull();

        const accessToken = await tokenService.issueAccessToken({
            sub: "u-55",
            clientId: "c1",
            scope: ["openid"],
            audience: "http://localhost:5000/oidc",
        });
        expect(await tokenService.verifySessionToken(accessToken)).toBeNull();
    });
});

describe("AccountService", () => {
    test("enforces registrationMode disabled, invite_token, password strength, and uniqueness", async () => {
        const store = new InMemoryIdentityStore();

        const disabledSvc = new AccountService(
            store,
            loadConfig({}, { registrationMode: "disabled" })
        );
        await expect(
            disabledSvc.registerUser({
                username: "u1",
                email: "u1@example.com",
                password: "strongpassword123",
            })
        ).rejects.toMatchObject({ code: "REGISTRATION_DISABLED", status: 403 });

        const inviteSvc = new AccountService(
            store,
            loadConfig(
                {},
                { registrationMode: "invite_token", registerToken: "secret-invite-code" }
            )
        );
        await expect(
            inviteSvc.registerUser({
                username: "u1",
                email: "u1@example.com",
                password: "strongpassword123",
                inviteToken: "wrong-code",
            })
        ).rejects.toMatchObject({ code: "INVALID_INVITE_TOKEN", status: 403 });

        await expect(
            inviteSvc.registerUser({
                username: "u1",
                email: "u1@example.com",
                password: "short",
                inviteToken: "secret-invite-code",
            })
        ).rejects.toMatchObject({ code: "WEAK_PASSWORD", status: 400 });

        await expect(
            inviteSvc.registerUser({
                username: "u1",
                email: "not-an-email",
                password: "strongpassword123",
                inviteToken: "secret-invite-code",
            })
        ).rejects.toMatchObject({ code: "INVALID_EMAIL", status: 400 });

        const created = await inviteSvc.registerUser({
            username: "u1",
            email: "U1@Example.COM",
            password: "strongpassword123",
            inviteToken: "secret-invite-code",
        });
        expect(created.email).toBe("u1@example.com");

        await expect(
            inviteSvc.registerUser({
                username: "u2",
                email: "u1@example.com",
                password: "strongpassword123",
                inviteToken: "secret-invite-code",
            })
        ).rejects.toMatchObject({ code: "USER_EXISTS", status: 409 });

        expect(await inviteSvc.authenticateUser("u1", "strongpassword123")).not.toBeNull();
        expect(await inviteSvc.authenticateUser("u1", "wrongpassword123")).toBeNull();
        expect(await inviteSvc.authenticateUser("missing-user", "strongpassword123")).toBeNull();
    });

    test("validates return_to URLs and blocks open redirect vectors (Review Focus #1)", async () => {
        const store = new InMemoryIdentityStore();
        await store.clients.upsert({
            id: "app1",
            name: "App 1",
            isPublic: true,
            redirectUris: ["http://localhost:3000/callback"],
            allowedScopes: ["openid"],
            grantTypes: ["authorization_code"],
        });

        const svc = new AccountService(
            store,
            loadConfig(
                {},
                {
                    oidc: { publicUrl: "http://localhost:5000" },
                    forwardAuth: { allowedHosts: ["app.internal", "*.corp.local"] },
                }
            )
        );

        expect(await svc.validateReturnTo("/oidc/authorize?client_id=app1&state=xyz")).toBe(
            "/oidc/authorize?client_id=app1&state=xyz"
        );
        expect(
            await svc.validateReturnTo("http://localhost:5000/oidc/authorize?client_id=app1&state=1")
        ).toBe("/oidc/authorize?client_id=app1&state=1");
        expect(await svc.validateReturnTo("http://localhost:3000/callback")).toBe(
            "http://localhost:3000/callback"
        );
        expect(await svc.validateReturnTo("https://app.internal/dashboard?tab=1")).toBe(
            "https://app.internal/dashboard?tab=1"
        );
        expect(await svc.validateReturnTo("https://metrics.corp.local/view")).toBe(
            "https://metrics.corp.local/view"
        );

        // Adversarial open redirect inputs
        expect(await svc.validateReturnTo(undefined)).toBe("/");
        expect(await svc.validateReturnTo("//evil.com/phish")).toBe("/");
        expect(await svc.validateReturnTo("/\\evil.com/phish")).toBe("/");
        expect(await svc.validateReturnTo("https://evil.com/callback")).toBe("/");
        expect(await svc.validateReturnTo("javascript:alert(1)")).toBe("/");
        expect(
            await svc.validateReturnTo("http://localhost:5000.evil.com/oidc/authorize?client_id=app1")
        ).toBe("/");
        expect(await svc.validateReturnTo("https://evilcorp.local/view")).toBe("/");
    });
});
