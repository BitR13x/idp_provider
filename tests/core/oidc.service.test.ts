import { describe, expect, test, beforeEach } from "bun:test";
import * as jose from "jose";
import { loadConfig } from "../../src/config";
import { computePkceS256Challenge, hashSecret } from "../../src/core/crypto";
import { KeyManager } from "../../src/core/keys";
import { InMemoryIdentityStore } from "../../src/adapters/memory/memory-store";
import { TokenService } from "../../src/core/token.service";
import { OidcService, OidcError } from "../../src/core/oidc.service";
import type { UserRecord } from "../../src/core/ports";

function buildBasicAuth(clientId: string, clientSecret: string): string {
    const encoded = `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`;
    return `Basic ${Buffer.from(encoded, "utf8").toString("base64")}`;
}

describe("OidcService", () => {
    const cfg = loadConfig(
        {},
        {
            oidc: {
                issuer: "http://localhost:5000/oidc",
                publicUrl: "http://localhost:5000",
                keys: { ephemeral: true },
                jwt: { kid: "oidc-k1", sessionSecret: "session-secret-test-123456" },
            },
        }
    );

    let store: InMemoryIdentityStore;
    let keyManager: KeyManager;
    let tokenService: TokenService;
    let oidcService: OidcService;
    let testUser: UserRecord;

    beforeEach(async () => {
        store = new InMemoryIdentityStore();
        keyManager = new KeyManager({ ...cfg.oidc.keys, kid: cfg.oidc.jwt.kid });
        await keyManager.initialize();
        tokenService = new TokenService(keyManager, cfg);
        oidcService = new OidcService(store, tokenService, keyManager, cfg);

        testUser = await store.users.create({
            username: "elliot",
            email: "elliot@ecorp.local",
            passwordHash: await hashSecret("correct-password-123"),
        });

        await store.clients.upsert({
            id: "conf-client",
            name: "Confidential Web App",
            secretHash: await hashSecret("conf:sec+1"),
            isPublic: false,
            redirectUris: ["http://localhost:3000/callback"],
            allowedScopes: ["openid", "profile", "email", "offline_access"],
            grantTypes: ["authorization_code", "refresh_token", "client_credentials"],
            defaultAudience: "http://api.ecorp.local",
        });

        await store.clients.upsert({
            id: "other-client",
            name: "Other App",
            secretHash: await hashSecret("other-secret"),
            isPublic: false,
            redirectUris: ["http://localhost:4000/callback"],
            allowedScopes: ["openid"],
            grantTypes: ["authorization_code", "refresh_token"],
        });

        await store.clients.upsert({
            id: "spa-public",
            name: "Public SPA",
            isPublic: true,
            redirectUris: ["http://localhost:5173/callback"],
            allowedScopes: ["openid", "profile"],
            grantTypes: ["authorization_code", "refresh_token"],
        });
    });

    test("returns compliant OIDC Discovery 1.0 metadata", () => {
        const meta = oidcService.getDiscoveryMetadata();
        expect(meta.issuer).toBe("http://localhost:5000/oidc");
        expect(meta.response_types_supported).toEqual(["code"]);
        expect(meta.subject_types_supported).toEqual(["public"]);
        expect(meta.grant_types_supported).toEqual([
            "authorization_code",
            "refresh_token",
            "client_credentials",
        ]);
        expect(meta.token_endpoint_auth_methods_supported).toEqual([
            "client_secret_basic",
            "client_secret_post",
            "none",
        ]);
        expect(meta.code_challenge_methods_supported).toEqual(["S256"]);
        expect(meta.introspection_endpoint).toBe("http://localhost:5000/oidc/introspect");
        expect(meta.revocation_endpoint).toBe("http://localhost:5000/oidc/revoke");
        expect(meta.end_session_endpoint).toBe("http://localhost:5000/oidc/end_session");
    });

    test("completes confidential authorization_code flow via Basic auth without api_aud and returns string refresh_token", async () => {
        const unauth = await oidcService.authorize({
            clientId: "conf-client",
            redirectUri: "http://localhost:3000/callback",
            responseType: "code",
            scope: "openid profile email",
            state: "st-1",
            user: null,
        });
        expect(unauth.type).toBe("login_required");

        const authz = await oidcService.authorize({
            clientId: "conf-client",
            redirectUri: "http://localhost:3000/callback",
            responseType: "code",
            scope: "openid profile email",
            state: "st-1",
            nonce: "nonce-123",
            user: testUser,
        });
        expect(authz.type).toBe("redirect");
        if (authz.type !== "redirect") throw new Error("expected redirect");

        const tokens = await oidcService.exchangeToken({
            grantType: "authorization_code",
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
            code: authz.code,
            redirectUri: "http://localhost:3000/callback",
        });

        expect(typeof tokens.access_token).toBe("string");
        expect(typeof tokens.id_token).toBe("string");
        expect(typeof tokens.refresh_token).toBe("string");
        expect(JSON.stringify(tokens)).not.toContain("hsPassword");
        expect(JSON.stringify(tokens)).not.toContain("passwordHash");
        expect(JSON.stringify(tokens)).not.toContain("conf:sec+1");

        const accessPayload = jose.decodeJwt(tokens.access_token);
        expect(accessPayload.aud).toBe("http://api.ecorp.local");

        const idPayload = jose.decodeJwt(tokens.id_token!);
        expect(idPayload.nonce).toBe("nonce-123");
        expect(idPayload.email).toBe("elliot@ecorp.local");
    });

    test("enforces PKCE S256 for public clients and rejects wrong code_verifier", async () => {
        await expect(
            oidcService.authorize({
                clientId: "spa-public",
                redirectUri: "http://localhost:5173/callback",
                responseType: "code",
                scope: "openid profile",
                user: testUser,
            })
        ).rejects.toMatchObject({ oauthError: "invalid_request", status: 400 });

        const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const challenge = computePkceS256Challenge(verifier);

        const authz = await oidcService.authorize({
            clientId: "spa-public",
            redirectUri: "http://localhost:5173/callback",
            responseType: "code",
            scope: "openid profile",
            codeChallenge: challenge,
            codeChallengeMethod: "S256",
            user: testUser,
        });
        if (authz.type !== "redirect") throw new Error("expected redirect");

        await expect(
            oidcService.exchangeToken({
                grantType: "authorization_code",
                clientId: "spa-public",
                code: authz.code,
                redirectUri: "http://localhost:5173/callback",
                codeVerifier: "wrong-verifier-value-that-fails-s256",
            })
        ).rejects.toMatchObject({ oauthError: "invalid_grant", status: 400 });

        // Issue a fresh code since failed exchange consumed the code to prevent brute force
        const authz2 = await oidcService.authorize({
            clientId: "spa-public",
            redirectUri: "http://localhost:5173/callback",
            responseType: "code",
            scope: "openid profile",
            codeChallenge: challenge,
            codeChallengeMethod: "S256",
            user: testUser,
        });
        if (authz2.type !== "redirect") throw new Error("expected redirect");

        const tokens = await oidcService.exchangeToken({
            grantType: "authorization_code",
            clientId: "spa-public",
            code: authz2.code,
            redirectUri: "http://localhost:5173/callback",
            codeVerifier: verifier,
        });
        expect(typeof tokens.access_token).toBe("string");
        expect(typeof tokens.refresh_token).toBe("string");
    });

    test("blocks code replay, cross-client swap, and redirect_uri mismatch (Review Focus #2)", async () => {
        const authz = await oidcService.authorize({
            clientId: "conf-client",
            redirectUri: "http://localhost:3000/callback",
            responseType: "code",
            scope: "openid",
            user: testUser,
        });
        if (authz.type !== "redirect") throw new Error("expected redirect");

        await oidcService.exchangeToken({
            grantType: "authorization_code",
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
            code: authz.code,
            redirectUri: "http://localhost:3000/callback",
        });

        // Replay of consumed code
        await expect(
            oidcService.exchangeToken({
                grantType: "authorization_code",
                basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
                code: authz.code,
                redirectUri: "http://localhost:3000/callback",
            })
        ).rejects.toMatchObject({ oauthError: "invalid_grant", status: 400 });

        // Cross-client code swap
        const authzCross = await oidcService.authorize({
            clientId: "conf-client",
            redirectUri: "http://localhost:3000/callback",
            responseType: "code",
            scope: "openid",
            user: testUser,
        });
        if (authzCross.type !== "redirect") throw new Error("expected redirect");

        await expect(
            oidcService.exchangeToken({
                grantType: "authorization_code",
                basicAuthHeader: buildBasicAuth("other-client", "other-secret"),
                code: authzCross.code,
                redirectUri: "http://localhost:3000/callback",
            })
        ).rejects.toMatchObject({ oauthError: "invalid_grant", status: 400 });

        // Mismatched redirect_uri
        const authzMismatch = await oidcService.authorize({
            clientId: "conf-client",
            redirectUri: "http://localhost:3000/callback",
            responseType: "code",
            scope: "openid",
            user: testUser,
        });
        if (authzMismatch.type !== "redirect") throw new Error("expected redirect");

        await expect(
            oidcService.exchangeToken({
                grantType: "authorization_code",
                basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
                code: authzMismatch.code,
                redirectUri: "http://localhost:3000/wrong-callback",
            })
        ).rejects.toMatchObject({ oauthError: "invalid_grant", status: 400 });
    });

    test("rotates refresh_token single-use and supports client_credentials M2M grant", async () => {
        const authz = await oidcService.authorize({
            clientId: "conf-client",
            redirectUri: "http://localhost:3000/callback",
            responseType: "code",
            scope: "openid profile",
            user: testUser,
        });
        if (authz.type !== "redirect") throw new Error("expected redirect");

        const initial = await oidcService.exchangeToken({
            grantType: "authorization_code",
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
            code: authz.code,
            redirectUri: "http://localhost:3000/callback",
        });

        const rotated = await oidcService.exchangeToken({
            grantType: "refresh_token",
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
            refreshToken: initial.refresh_token,
        });
        expect(typeof rotated.refresh_token).toBe("string");
        expect(rotated.refresh_token).not.toBe(initial.refresh_token);

        await expect(
            oidcService.exchangeToken({
                grantType: "refresh_token",
                basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
                refreshToken: initial.refresh_token,
            })
        ).rejects.toMatchObject({ oauthError: "invalid_grant", status: 400 });

        // M2M client_credentials grant
        const m2m = await oidcService.exchangeToken({
            grantType: "client_credentials",
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
            scope: "openid profile",
            resource: "http://m2m.internal",
        });
        expect(typeof m2m.access_token).toBe("string");
        expect(m2m.id_token).toBeUndefined();
        expect(m2m.refresh_token).toBeUndefined();
        expect(jose.decodeProtectedHeader(m2m.access_token).typ).toBe("at+jwt");
        expect(jose.decodeJwt(m2m.access_token).sub).toBe("conf-client");
        expect(jose.decodeJwt(m2m.access_token).aud).toBe("http://m2m.internal");

        // Public clients cannot use client_credentials
        await expect(
            oidcService.exchangeToken({
                grantType: "client_credentials",
                clientId: "spa-public",
            })
        ).rejects.toMatchObject({ oauthError: "unauthorized_client" });
    });

    test("filters userinfo by scope, rejects ID tokens (Review Focus #3), and supports introspect/revoke", async () => {
        const authz = await oidcService.authorize({
            clientId: "conf-client",
            redirectUri: "http://localhost:3000/callback",
            responseType: "code",
            scope: "openid profile",
            user: testUser,
        });
        if (authz.type !== "redirect") throw new Error("expected redirect");

        const tokens = await oidcService.exchangeToken({
            grantType: "authorization_code",
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
            code: authz.code,
            redirectUri: "http://localhost:3000/callback",
        });

        await expect(oidcService.getUserInfo(tokens.id_token!)).rejects.toMatchObject({
            oauthError: "invalid_token",
            status: 401,
        });

        const profile = await oidcService.getUserInfo(tokens.access_token);
        expect(profile.sub).toBe(testUser.id);
        expect(profile.name).toBe("elliot");
        expect(profile.email).toBeUndefined(); // email scope was not requested!

        const activeAccess = await oidcService.introspectToken({
            token: tokens.access_token,
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
        });
        expect(activeAccess.active).toBe(true);
        expect(activeAccess.sub).toBe(testUser.id);

        const activeRefresh = await oidcService.introspectToken({
            token: tokens.refresh_token!,
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
        });
        expect(activeRefresh.active).toBe(true);

        await oidcService.revokeToken({
            token: tokens.refresh_token!,
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
        });

        const revokedRefresh = await oidcService.introspectToken({
            token: tokens.refresh_token!,
            basicAuthHeader: buildBasicAuth("conf-client", "conf:sec+1"),
        });
        expect(revokedRefresh.active).toBe(false);
    });
});
