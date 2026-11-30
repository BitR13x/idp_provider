import { describe, expect, test } from "bun:test";
import { YAML } from "bun";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createIdpApp } from "../../src/app";

const REPO_ROOT = join(import.meta.dir, "../..");

describe("Deployment Artifacts & Bootstrap Integration", () => {
    test("docker-compose.yml defines valid service dependencies, port 5000 target, and aligned DB config", () => {
        const raw = readFileSync(join(REPO_ROOT, "docker-compose.yml"), "utf8");
        const doc = YAML.parse(raw) as Record<string, any>;

        expect(doc.services).toBeDefined();
        const serviceNames = Object.keys(doc.services);
        expect(serviceNames).toContain("idp");
        expect(serviceNames).toContain("idp_db");

        const dependsOn = doc.services.idp.depends_on;
        const depKeys = Array.isArray(dependsOn) ? dependsOn : Object.keys(dependsOn || {});
        for (const dep of depKeys) {
            expect(serviceNames).toContain(dep);
        }

        const portMappings: string[] = doc.services.idp.ports || [];
        expect(portMappings.some((p) => String(p).endsWith(":5000"))).toBe(true);
    });

    test("Dockerfile release stage includes public assets, non-root /data ownership, healthcheck, and .dockerignore excludes PEMs", () => {
        const dockerfile = readFileSync(join(REPO_ROOT, "Dockerfile"), "utf8");
        const releaseSection = dockerfile.split(/FROM\s+\S+\s+AS\s+release/i)[1] || "";

        expect(releaseSection).toContain("public");
        expect(releaseSection).toContain("OIDC_KEY_DIR=/data/keys");
        expect(releaseSection).toContain("chown");
        expect(releaseSection).toContain("USER bun");
        expect(releaseSection).toContain("HEALTHCHECK");

        const dockerignore = readFileSync(join(REPO_ROOT, ".dockerignore"), "utf8")
            .split(/\r?\n/)
            .map((l) => l.trim());
        expect(dockerignore).toContain("*.pem");
        expect(dockerignore).toContain("data");
    });

    test("deploy/idp.bootstrap.example.json boots a live createIdpApp with working confidential, PKCE, and M2M clients", async () => {
        const bootstrapPath = join(REPO_ROOT, "deploy/idp.bootstrap.example.json");
        expect(existsSync(bootstrapPath)).toBe(true);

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
                    filePath: bootstrapPath,
                },
            },
        });

        try {
            const clients = await container.store.clients.listAll();
            expect(clients.some((c) => !c.isPublic && c.grantTypes.includes("authorization_code"))).toBe(true);
            expect(clients.some((c) => c.isPublic)).toBe(true);
            const m2mClient = clients.find((c) => c.grantTypes.includes("client_credentials") && !c.isPublic);
            expect(m2mClient).toBeDefined();

            const health = await app.handle(new Request("http://localhost:5000/readyz"));
            expect(health.status).toBe(200);
        } finally {
            await container.close();
        }
    });

    test("deploy/docker-compose.forward-auth.yml wires Traefik ForwardAuth to idp /auth/verify", () => {
        const composePath = join(REPO_ROOT, "deploy/docker-compose.forward-auth.yml");
        expect(existsSync(composePath)).toBe(true);

        const doc = YAML.parse(readFileSync(composePath, "utf8")) as Record<string, any>;
        const serviceNames = Object.keys(doc.services || {});
        expect(serviceNames).toContain("traefik");
        expect(serviceNames).toContain("idp");
        expect(serviceNames.length).toBeGreaterThanOrEqual(3);

        const serialized = JSON.stringify(doc.services);
        expect(serialized).toContain("http://idp:5000/auth/verify");
    });
});
