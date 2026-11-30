import { v4 as uuidv4 } from "uuid";
import type {
    AuthCodeRecord,
    ClientRecord,
    IdentityStore,
    RefreshTokenRecord,
    UserRecord,
} from "../../core/ports";

export class InMemoryIdentityStore implements IdentityStore {
    private readonly usersById = new Map<string, UserRecord>();
    private readonly clientsById = new Map<string, ClientRecord>();
    private readonly authCodesByCode = new Map<string, AuthCodeRecord>();
    private readonly refreshTokensById = new Map<string, RefreshTokenRecord>();

    public readonly users: IdentityStore["users"] = {
        findById: async (id) => {
            const u = this.usersById.get(id);
            return u ? { ...u, createdAt: new Date(u.createdAt) } : null;
        },
        findByUsername: async (username) => {
            for (const u of this.usersById.values()) {
                if (u.username === username) {
                    return { ...u, createdAt: new Date(u.createdAt) };
                }
            }
            return null;
        },
        findByEmail: async (email) => {
            const normalized = email.trim().toLowerCase();
            for (const u of this.usersById.values()) {
                if (u.email === normalized) {
                    return { ...u, createdAt: new Date(u.createdAt) };
                }
            }
            return null;
        },
        create: async (input) => {
            const normalizedEmail = input.email.trim().toLowerCase();
            for (const existing of this.usersById.values()) {
                if (existing.username === input.username) {
                    throw new Error(`Username '${input.username}' already exists`);
                }
                if (existing.email === normalizedEmail) {
                    throw new Error(`Email '${normalizedEmail}' already exists`);
                }
            }
            const record: UserRecord = {
                id: input.id || uuidv4(),
                username: input.username,
                email: normalizedEmail,
                passwordHash: input.passwordHash,
                createdAt: new Date(),
            };
            this.usersById.set(record.id, record);
            return { ...record, createdAt: new Date(record.createdAt) };
        },
    };

    public readonly clients: IdentityStore["clients"] = {
        findById: async (id) => {
            const c = this.clientsById.get(id);
            return c ? this.cloneClient(c) : null;
        },
        listAll: async () => {
            return Array.from(this.clientsById.values()).map((c) => this.cloneClient(c));
        },
        upsert: async (client) => {
            const cloned = this.cloneClient(client);
            this.clientsById.set(cloned.id, cloned);
            return this.cloneClient(cloned);
        },
    };

    public readonly authCodes: IdentityStore["authCodes"] = {
        save: async (record) => {
            const copy: AuthCodeRecord = {
                ...record,
                scope: [...record.scope],
                expiresAt: new Date(record.expiresAt),
            };
            this.authCodesByCode.set(copy.code, copy);
            return { ...copy, scope: [...copy.scope], expiresAt: new Date(copy.expiresAt) };
        },
        consume: async (code) => {
            const existing = this.authCodesByCode.get(code);
            if (!existing) return null;
            this.authCodesByCode.delete(code);
            return {
                ...existing,
                scope: [...existing.scope],
                expiresAt: new Date(existing.expiresAt),
            };
        },
        deleteExpired: async (now = new Date()) => {
            let deleted = 0;
            for (const [code, rec] of this.authCodesByCode.entries()) {
                if (rec.expiresAt <= now) {
                    this.authCodesByCode.delete(code);
                    deleted++;
                }
            }
            return deleted;
        },
    };

    public readonly refreshTokens: IdentityStore["refreshTokens"] = {
        create: async (input) => {
            const record: RefreshTokenRecord = {
                id: input.id || uuidv4(),
                userId: input.userId,
                clientId: input.clientId,
                scope: [...input.scope],
                audience: input.audience,
                expiresAt: new Date(input.expiresAt),
            };
            this.refreshTokensById.set(record.id, record);
            return { ...record, scope: [...record.scope], expiresAt: new Date(record.expiresAt) };
        },
        consume: async (id) => {
            const existing = this.refreshTokensById.get(id);
            if (!existing) return null;
            this.refreshTokensById.delete(id);
            return {
                ...existing,
                scope: [...existing.scope],
                expiresAt: new Date(existing.expiresAt),
            };
        },
        findById: async (id) => {
            const existing = this.refreshTokensById.get(id);
            if (!existing) return null;
            return {
                ...existing,
                scope: [...existing.scope],
                expiresAt: new Date(existing.expiresAt),
            };
        },
        revoke: async (id) => {
            return this.refreshTokensById.delete(id);
        },
        deleteExpired: async (now = new Date()) => {
            let deleted = 0;
            for (const [id, rec] of this.refreshTokensById.entries()) {
                if (rec.expiresAt <= now) {
                    this.refreshTokensById.delete(id);
                    deleted++;
                }
            }
            return deleted;
        },
    };

    public async ping(): Promise<boolean> {
        return true;
    }

    private cloneClient(client: ClientRecord): ClientRecord {
        return {
            ...client,
            redirectUris: [...client.redirectUris],
            allowedScopes: [...client.allowedScopes],
            grantTypes: [...client.grantTypes],
        };
    }
}
