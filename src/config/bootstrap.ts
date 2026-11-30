import { existsSync, readFileSync } from "node:fs";
import type { GrantType, IdpConfig } from "./index";
import { hashSecret } from "../core/crypto";
import type { IdentityStore } from "../core/ports";

export interface BootstrapClientInput {
    id: string;
    name: string;
    secret?: string;
    secretHash?: string;
    isPublic?: boolean;
    redirectUris?: string[];
    allowedScopes?: string[];
    grantTypes?: GrantType[];
    defaultAudience?: string;
}

export interface BootstrapUserInput {
    username: string;
    email: string;
    password?: string;
    passwordHash?: string;
}

interface BootstrapDocument {
    clients?: BootstrapClientInput[];
    users?: BootstrapUserInput[];
}

async function resolveHash(rawSecret?: string, preHashed?: string): Promise<string | undefined> {
    if (preHashed) return preHashed;
    if (!rawSecret) return undefined;
    if (rawSecret.startsWith("$argon2")) return rawSecret;
    return hashSecret(rawSecret);
}

export async function bootstrapIdentityStore(
    store: IdentityStore,
    config: IdpConfig
): Promise<{ clientsSeeded: number; usersSeeded: number }> {
    const clientInputs: BootstrapClientInput[] = [];
    const userInputs: BootstrapUserInput[] = [];

    if (config.bootstrap.seedDemoClient) {
        clientInputs.push({
            id: config.bootstrap.demoClientId,
            name: "Demo Application",
            secret: config.bootstrap.demoClientSecret,
            isPublic: false,
            redirectUris: [
                `${config.oidc.publicUrl}/callback`,
                "https://oauth.pstmn.io/v1/callback",
            ],
            allowedScopes: ["openid", "default", "profile", "email", "api:read", "api:write"],
            grantTypes: ["authorization_code", "refresh_token", "client_credentials"],
            defaultAudience: config.oidc.issuer,
        });
    }

    if (config.bootstrap.filePath) {
        if (!existsSync(config.bootstrap.filePath)) {
            throw new Error(`OIDC_BOOTSTRAP_FILE does not exist: ${config.bootstrap.filePath}`);
        }
        const parsed = JSON.parse(
            readFileSync(config.bootstrap.filePath, "utf8")
        ) as BootstrapDocument;
        if (Array.isArray(parsed.clients)) clientInputs.push(...parsed.clients);
        if (Array.isArray(parsed.users)) userInputs.push(...parsed.users);
    }

    if (config.bootstrap.clientsJson) {
        const parsedClients = JSON.parse(config.bootstrap.clientsJson) as BootstrapClientInput[];
        if (Array.isArray(parsedClients)) clientInputs.push(...parsedClients);
    }

    if (config.bootstrap.usersJson) {
        const parsedUsers = JSON.parse(config.bootstrap.usersJson) as BootstrapUserInput[];
        if (Array.isArray(parsedUsers)) userInputs.push(...parsedUsers);
    }

    let clientsSeeded = 0;
    for (const c of clientInputs) {
        const isPublic = Boolean(c.isPublic);
        const secretHash = isPublic ? undefined : await resolveHash(c.secret, c.secretHash);
        const defaultGrants: GrantType[] = isPublic
            ? ["authorization_code", "refresh_token"]
            : ["authorization_code", "refresh_token", "client_credentials"];

        await store.clients.upsert({
            id: c.id,
            name: c.name,
            secretHash,
            isPublic,
            redirectUris: c.redirectUris || [],
            allowedScopes: c.allowedScopes || ["openid", "profile", "email"],
            grantTypes: c.grantTypes && c.grantTypes.length > 0 ? c.grantTypes : defaultGrants,
            defaultAudience: c.defaultAudience,
        });
        clientsSeeded++;
    }

    let usersSeeded = 0;
    for (const u of userInputs) {
        const existingByUsername = await store.users.findByUsername(u.username);
        const existingByEmail = await store.users.findByEmail(u.email);
        if (existingByUsername || existingByEmail) continue;

        const passwordHash = await resolveHash(u.password, u.passwordHash);
        if (!passwordHash) {
            throw new Error(`Bootstrap user '${u.username}' is missing password or passwordHash`);
        }

        await store.users.create({
            username: u.username,
            email: u.email,
            passwordHash,
        });
        usersSeeded++;
    }

    return { clientsSeeded, usersSeeded };
}
