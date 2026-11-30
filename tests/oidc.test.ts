import { describe, expect, it, beforeAll, afterAll } from "bun:test";
import { rmSync } from "node:fs";
import { Elysia } from "elysia";
import { oidcRoutes } from "../src/routes/oidc";
import { accountRoutes } from "../src/routes/account";
import { AppDataSource } from "../src/database/ormconfig";
import { initializeKeys } from "../src/utils/keys";
import { Client } from "../src/database/entities/Client";
import { User } from "../src/database/entities/User";
import { config } from "../src/config";
import { v4 as uuidv4 } from "uuid";
import argon2 from "argon2";

const app = new Elysia().use(accountRoutes).use(oidcRoutes);

describe("OIDC Provider Tests", () => {
    let authCode: string;
    let accessToken: string;
    let sessionCookie: string;

    beforeAll(async () => {
        if (!AppDataSource.isInitialized) {
            await AppDataSource.initialize();
        }
        await initializeKeys({ ephemeral: true });

        const clientRepo = AppDataSource.getRepository(Client);
        await clientRepo.save({
            id: "test-client",
            secret: "test-secret",
            is_public: false,
            redirect_uris: ["http://localhost:3000/callback"],
            allowed_scopes: ["openid", "profile", "email"],
            grant_types: ["authorization_code", "refresh_token"],
            name: "Test App",
        });

        const userRepo = AppDataSource.getRepository(User);
        let testUser = await userRepo.findOneBy({ username: "testuser" });
        const validHash = await argon2.hash("testpassword");

        if (!testUser) {
            testUser = new User();
            testUser.id = uuidv4();
            testUser.username = "testuser";
            testUser.email = "testuser@example.com";
            testUser.hsPassword = validHash;
            await userRepo.save(testUser);
        } else {
            testUser.hsPassword = validHash;
            await userRepo.save(testUser);
        }

        const loginRes = await app.handle(
            new Request("http://localhost:5000/login", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ username: "testuser", password: "testpassword" }),
            })
        );

        if (loginRes.status >= 400) {
            const errBody = await loginRes.text();
            throw new Error(`Login failed with status ${loginRes.status}: ${errBody}`);
        }

        const setCookie = loginRes.headers.get("Set-Cookie");
        if (!setCookie) {
            throw new Error("Login success but no Set-Cookie header");
        }
        sessionCookie = setCookie.split(";")[0];
    });

    afterAll(async () => {
        if (AppDataSource.isInitialized) {
            await AppDataSource.destroy();
        }
        rmSync("idp.sqlite", { force: true });
    });

    it("GET /.well-known/openid-configuration returns valid metadata", async () => {
        const response = await app.handle(
            new Request("http://localhost/oidc/.well-known/openid-configuration")
        );
        const json = await response.json();

        expect(response.status).toBe(200);
        expect(json.issuer).toBe(config.oidc.issuer);
    });

    it("GET /jwks.json returns public keys", async () => {
        const response = await app.handle(
            new Request("http://localhost/oidc/.well-known/jwks.json")
        );
        const json = await response.json();

        expect(response.status).toBe(200);
        expect(json.keys).toBeArray();
    });

    it("GET /authorize redirects to login if no session", async () => {
        const params = new URLSearchParams({
            client_id: "test-client",
            redirect_uri: "http://localhost:3000/callback",
            response_type: "code",
            scope: "openid profile",
        });

        const response = await app.handle(
            new Request(`http://localhost/oidc/authorize?${params.toString()}`)
        );

        expect(response.status).toBe(302);
        expect(response.headers.get("Location")).toContain("/login");
    });

    it("GET /authorize redirects with code if session exists", async () => {
        const params = new URLSearchParams({
            client_id: "test-client",
            redirect_uri: "http://localhost:3000/callback",
            response_type: "code",
            scope: "openid profile",
            state: "xyz123",
        });

        const response = await app.handle(
            new Request(`http://localhost/oidc/authorize?${params.toString()}`, {
                headers: { cookie: sessionCookie },
            })
        );

        expect(response.status).toBe(302);
        const location = response.headers.get("Location")!;
        const url = new URL(location);

        authCode = url.searchParams.get("code")!;
        expect(authCode).toBeDefined();
        expect(url.searchParams.get("state")).toBe("xyz123");
    });

    it("POST /token exchanges code for tokens", async () => {
        const body = {
            client_id: "test-client",
            client_secret: "test-secret",
            code: authCode,
            grant_type: "authorization_code",
            api_aud: "http://test-api.com",
            redirect_uri: "http://localhost:3000/callback",
        };

        const response = await app.handle(
            new Request("http://localhost/oidc/token", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(body),
            })
        );

        const json = await response.json();
        expect(response.status).toBe(200);
        expect(typeof json.refresh_token).toBe("string");
        accessToken = json.access_token;
    });

    it("GET /userinfo returns profile", async () => {
        const response = await app.handle(
            new Request("http://localhost/oidc/userinfo", {
                headers: { Authorization: `Bearer ${accessToken}` },
            })
        );

        const json = await response.json();
        expect(response.status).toBe(200);
        expect(json.name).toBe("testuser");
    });
});
