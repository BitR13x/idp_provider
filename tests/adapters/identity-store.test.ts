import { describe, expect, test, beforeEach, afterEach } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DataSource } from "typeorm";
import { loadConfig } from "../../src/config";
import { verifySecret } from "../../src/core/crypto";
import type { IdentityStore } from "../../src/core/ports";
import { InMemoryIdentityStore } from "../../src/adapters/memory/memory-store";
import { createDataSource } from "../../src/adapters/typeorm/datasource";
import { TypeOrmIdentityStore } from "../../src/adapters/typeorm/typeorm-store";
import { bootstrapIdentityStore } from "../../src/config/bootstrap";

function runIdentityStoreContractSuite(
    label: string,
    factory: () => Promise<{ store: IdentityStore; cleanup?: () => Promise<void> }>
) {
    describe(`IdentityStore contract (${label})`, () => {
        let store: IdentityStore;
        let cleanup: (() => Promise<void>) | undefined;

        beforeEach(async () => {
            const built = await factory();
            store = built.store;
            cleanup = built.cleanup;
        });

        afterEach(async () => {
            if (cleanup) await cleanup();
        });

        test("normalizes email and enforces unique username and email", async () => {
            expect(await store.ping()).toBe(true);

            const created = await store.users.create({
                username: "alice",
                email: "  Alice@Example.COM ",
                passwordHash: "hash-1",
            });

            expect(created.id).toBeString();
            expect(created.email).toBe("alice@example.com");
            expect((await store.users.findById(created.id))?.username).toBe("alice");
            expect((await store.users.findByUsername("alice"))?.id).toBe(created.id);
            expect((await store.users.findByEmail("ALICE@example.com"))?.id).toBe(created.id);

            await expect(
                store.users.create({
                    username: "alice",
                    email: "other@example.com",
                    passwordHash: "hash-2",
                })
            ).rejects.toThrow();

            await expect(
                store.users.create({
                    username: "bob",
                    email: "alice@example.com",
                    passwordHash: "hash-3",
                })
            ).rejects.toThrow();
        });

        test("upserts and lists confidential and public clients idempotently", async () => {
            await store.clients.upsert({
                id: "spa-client",
                name: "SPA App",
                isPublic: true,
                redirectUris: ["http://localhost:3000/cb"],
                allowedScopes: ["openid", "profile"],
                grantTypes: ["authorization_code", "refresh_token"],
                defaultAudience: "http://api.internal",
            });

            await store.clients.upsert({
                id: "spa-client",
                name: "SPA App v2",
                isPublic: true,
                redirectUris: ["http://localhost:3000/cb", "http://localhost:3000/cb2"],
                allowedScopes: ["openid", "profile", "email"],
                grantTypes: ["authorization_code"],
                defaultAudience: "http://api.v2",
            });

            const fetched = await store.clients.findById("spa-client");
            expect(fetched).not.toBeNull();
            expect(fetched?.name).toBe("SPA App v2");
            expect(fetched?.isPublic).toBe(true);
            expect(fetched?.redirectUris).toEqual([
                "http://localhost:3000/cb",
                "http://localhost:3000/cb2",
            ]);
            expect(fetched?.defaultAudience).toBe("http://api.v2");

            const all = await store.clients.listAll();
            expect(all).toHaveLength(1);
        });

        test("consumes authorization codes atomically once and purges expired codes", async () => {
            const user = await store.users.create({
                username: "codeuser",
                email: "code@example.com",
                passwordHash: "hash",
            });
            await store.clients.upsert({
                id: "c1",
                name: "Client 1",
                secretHash: "sh",
                isPublic: false,
                redirectUris: ["http://localhost/cb"],
                allowedScopes: ["openid"],
                grantTypes: ["authorization_code"],
            });

            await store.authCodes.save({
                code: "code-once",
                userId: user.id,
                clientId: "c1",
                redirectUri: "http://localhost/cb",
                scope: ["openid", "profile"],
                nonce: "n123",
                codeChallenge: "chal123",
                codeChallengeMethod: "S256",
                expiresAt: new Date(Date.now() + 60_000),
            });

            const first = await store.authCodes.consume("code-once");
            expect(first).not.toBeNull();
            expect(first?.redirectUri).toBe("http://localhost/cb");
            expect(first?.codeChallenge).toBe("chal123");
            expect(first?.codeChallengeMethod).toBe("S256");

            const second = await store.authCodes.consume("code-once");
            expect(second).toBeNull();

            await store.authCodes.save({
                code: "expired-code",
                userId: user.id,
                clientId: "c1",
                redirectUri: "http://localhost/cb",
                scope: ["openid"],
                expiresAt: new Date(Date.now() - 5_000),
            });

            const deleted = await store.authCodes.deleteExpired(new Date());
            expect(deleted).toBe(1);
            expect(await store.authCodes.consume("expired-code")).toBeNull();
        });

        test("rotates, inspects, revokes, and expires refresh tokens", async () => {
            const user = await store.users.create({
                username: "rtuser",
                email: "rt@example.com",
                passwordHash: "hash",
            });
            await store.clients.upsert({
                id: "c2",
                name: "Client 2",
                secretHash: "sh",
                isPublic: false,
                redirectUris: ["http://localhost/cb"],
                allowedScopes: ["openid"],
                grantTypes: ["authorization_code", "refresh_token"],
            });

            const rt = await store.refreshTokens.create({
                userId: user.id,
                clientId: "c2",
                scope: ["openid", "email"],
                audience: "http://api.local",
                expiresAt: new Date(Date.now() + 60_000),
            });

            expect((await store.refreshTokens.findById(rt.id))?.audience).toBe("http://api.local");

            const consumed = await store.refreshTokens.consume(rt.id);
            expect(consumed?.id).toBe(rt.id);
            expect(await store.refreshTokens.consume(rt.id)).toBeNull();

            const revocable = await store.refreshTokens.create({
                userId: user.id,
                clientId: "c2",
                scope: ["openid"],
                audience: "http://api.local",
                expiresAt: new Date(Date.now() + 60_000),
            });
            expect(await store.refreshTokens.revoke(revocable.id)).toBe(true);
            expect(await store.refreshTokens.revoke(revocable.id)).toBe(false);
            expect(await store.refreshTokens.findById(revocable.id)).toBeNull();
        });
    });
}

runIdentityStoreContractSuite("InMemoryIdentityStore", async () => ({
    store: new InMemoryIdentityStore(),
}));

runIdentityStoreContractSuite("TypeOrmIdentityStore (SQLite :memory:)", async () => {
    const cfg = loadConfig({}, { database: { type: "sqlite", sqlitePath: ":memory:" } });
    const ds: DataSource = createDataSource(cfg.database);
    await ds.initialize();
    return {
        store: new TypeOrmIdentityStore(ds),
        cleanup: async () => {
            if (ds.isInitialized) await ds.destroy();
        },
    };
});

describe("createDataSource & bootstrapIdentityStore", () => {
    test("builds PostgreSQL DataSource from DATABASE_URL without connecting", () => {
        const cfg = loadConfig({
            DATABASE_URL: "postgres://postgres:pw@db:5432/idp_prod",
        });
        const ds = createDataSource(cfg.database);
        expect(ds.options.type).toBe("postgres");
        expect((ds.options as any).url).toBe("postgres://postgres:pw@db:5432/idp_prod");
    });

    test("seeds clients and users idempotently from file and JSON env with hashed secrets", async () => {
        const tempDir = mkdtempSync(join(tmpdir(), "idp-bootstrap-"));
        const bootstrapPath = join(tempDir, "bootstrap.json");
        writeFileSync(
            bootstrapPath,
            JSON.stringify({
                clients: [
                    {
                        id: "m2m-worker",
                        name: "Workflow Worker",
                        secret: "worker-plain-secret",
                        redirectUris: [],
                        allowedScopes: ["workflow:run"],
                        grantTypes: ["client_credentials"],
                        defaultAudience: "http://workflow-api",
                    },
                ],
                users: [
                    {
                        username: "admin",
                        email: "Admin@Workflow.Local",
                        password: "admin-strong-password",
                    },
                ],
            }),
            "utf8"
        );

        try {
            const store = new InMemoryIdentityStore();
            const cfg = loadConfig({
                OIDC_BOOTSTRAP_FILE: bootstrapPath,
                OIDC_CLIENTS_JSON: JSON.stringify([
                    {
                        id: "spa-ui",
                        name: "Workflow UI",
                        isPublic: true,
                        redirectUris: ["http://localhost:4000/callback"],
                        allowedScopes: ["openid", "profile"],
                    },
                ]),
                SEED_DEMO_CLIENT: "false",
            });

            const firstRun = await bootstrapIdentityStore(store, cfg);
            expect(firstRun.clientsSeeded).toBe(2);
            expect(firstRun.usersSeeded).toBe(1);

            const secondRun = await bootstrapIdentityStore(store, cfg);
            expect(secondRun.usersSeeded).toBe(0);

            const worker = await store.clients.findById("m2m-worker");
            expect(worker?.secretHash).toBeDefined();
            expect(worker?.secretHash).not.toBe("worker-plain-secret");
            expect(await verifySecret(worker!.secretHash!, "worker-plain-secret")).toBe(true);

            const admin = await store.users.findByEmail("admin@workflow.local");
            expect(admin).not.toBeNull();
            expect(await verifySecret(admin!.passwordHash, "admin-strong-password")).toBe(true);
        } finally {
            rmSync(tempDir, { recursive: true, force: true });
        }
    });
});
