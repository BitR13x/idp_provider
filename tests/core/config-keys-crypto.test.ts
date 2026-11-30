import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as jose from "jose";
import { loadConfig } from "../../src/config";
import {
    hashSecret,
    verifySecret,
    verifySecretTimingSafe,
    constantTimeEqual,
    computePkceS256Challenge,
    verifyPkceS256,
} from "../../src/core/crypto";
import { KeyManager } from "../../src/core/keys";

describe("loadConfig", () => {
    test("parses port, host, forwardAuth hosts, and postgres DATABASE_URL", () => {
        const cfg = loadConfig({
            PORT: "6001",
            HOST: "127.0.0.1",
            DATABASE_URL: "postgres://u:p@db:5432/idp",
            FORWARD_AUTH_ALLOWED_HOSTS: "app.internal, *.corp.local ",
        });

        expect(cfg.port).toBe(6001);
        expect(cfg.host).toBe("127.0.0.1");
        expect(cfg.database.type).toBe("postgres");
        expect(cfg.database.url).toBe("postgres://u:p@db:5432/idp");
        expect(cfg.forwardAuth.allowedHosts).toEqual(["app.internal", "*.corp.local"]);
        expect(cfg.registrationMode).toBe("open");
        expect(cfg.bootstrap.seedDemoClient).toBe(true);
    });

    test("fails fast in production when SESSION_SECRET is unset or default", () => {
        expect(() => loadConfig({ NODE_ENV: "production" })).toThrow(
            "SESSION_SECRET must be set in production"
        );
        expect(() =>
            loadConfig({ NODE_ENV: "production", SESSION_SECRET: "dev-session-secret-change-me" })
        ).toThrow("SESSION_SECRET must be set in production");
    });

    test("defaults production to invite_token registration and disables demo seeding", () => {
        const cfg = loadConfig({
            NODE_ENV: "production",
            SESSION_SECRET: "prod-session-secret-at-least-32-chars",
            REGISTER_TOKEN: "invite-only-token",
        });

        expect(cfg.env).toBe("production");
        expect(cfg.registrationMode).toBe("invite_token");
        expect(cfg.bootstrap.seedDemoClient).toBe(false);
    });
});

describe("crypto primitives", () => {
    test("computes RFC 7636 Appendix B S256 PKCE challenge and verifies verifiers", () => {
        const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        expect(computePkceS256Challenge(verifier)).toBe(expectedChallenge);
        expect(verifyPkceS256(verifier, expectedChallenge)).toBe(true);
        expect(verifyPkceS256("wrong-verifier-value-that-does-not-match-at-all", expectedChallenge)).toBe(false);
    });

    test("hashes and verifies secrets including timing-safe missing hash path", async () => {
        const hashed = await hashSecret("correct-horse-battery");
        expect(await verifySecret(hashed, "correct-horse-battery")).toBe(true);
        expect(await verifySecret(hashed, "wrong-password")).toBe(false);
        expect(await verifySecretTimingSafe(hashed, "correct-horse-battery")).toBe(true);
        expect(await verifySecretTimingSafe(undefined, "any-password")).toBe(false);
    });

    test("compares strings in constant time across equal and unequal lengths", () => {
        expect(constantTimeEqual("secret-token-1", "secret-token-1")).toBe(true);
        expect(constantTimeEqual("secret-token-1", "secret-token-2")).toBe(false);
        expect(constantTimeEqual("short", "much-longer-secret")).toBe(false);
    });
});

describe("KeyManager", () => {
    test("generates ephemeral RSA-2048 keys in memory and signs verifiable JWTs", async () => {
        const km = new KeyManager({
            ephemeral: true,
            keyDir: "/tmp/nonexistent-ephemeral-dir",
            kid: "ephemeral-k1",
        });

        expect(km.isInitialized()).toBe(false);
        await km.initialize();
        expect(km.isInitialized()).toBe(true);

        const jwks = km.getJWKS();
        expect(jwks.keys).toHaveLength(1);
        expect(jwks.keys[0].kid).toBe("ephemeral-k1");
        expect(jwks.keys[0].alg).toBe("RS256");
        expect(jwks.keys[0].use).toBe("sig");

        const { privateKey, kid, alg } = km.getSigningKey();
        const token = await new jose.SignJWT({ sub: "u1" })
            .setProtectedHeader({ alg, kid })
            .sign(privateKey);

        const verifyKey = await km.getVerificationKey(kid);
        const { payload } = await jose.jwtVerify(token, verifyKey);
        expect(payload.sub).toBe("u1");
    });

    test("imports both PKCS#8 and PKCS#1 PEM private keys", async () => {
        const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
        const pkcs1Pem = pair.privateKey.export({ type: "pkcs1", format: "pem" }).toString();
        const pkcs8Pem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

        expect(pkcs1Pem).toContain("BEGIN RSA PRIVATE KEY");
        expect(pkcs8Pem).toContain("BEGIN PRIVATE KEY");

        const km1 = new KeyManager({
            ephemeral: false,
            keyDir: "/tmp/unused",
            kid: "pkcs1-key",
            privateKeyPem: pkcs1Pem,
        });
        await km1.initialize();

        const km8 = new KeyManager({
            ephemeral: false,
            keyDir: "/tmp/unused",
            kid: "pkcs8-key",
            privateKeyPem: pkcs8Pem,
        });
        await km8.initialize();

        expect(km1.getJWKS().keys[0].n).toBe(km8.getJWKS().keys[0].n);
    });

    test("auto-generates and persists keypair in keyDir across restarts", async () => {
        const tempDir = mkdtempSync(join(tmpdir(), "idp-keys-"));
        try {
            const first = new KeyManager({
                ephemeral: false,
                keyDir: tempDir,
                kid: "persisted-kid",
            });
            await first.initialize();
            expect(existsSync(join(tempDir, "private.pem"))).toBe(true);
            expect(existsSync(join(tempDir, "public.pem"))).toBe(true);

            const second = new KeyManager({
                ephemeral: false,
                keyDir: tempDir,
                kid: "persisted-kid",
            });
            await second.initialize();
            expect(second.getJWKS().keys[0].n).toBe(first.getJWKS().keys[0].n);
        } finally {
            rmSync(tempDir, { recursive: true, force: true });
        }
    });
});
