import { LessThanOrEqual, type DataSource } from "typeorm";
import type { GrantType } from "../../config";
import type {
    AuthCodeRecord,
    ClientRecord,
    IdentityStore,
    RefreshTokenRecord,
    UserRecord,
} from "../../core/ports";
import { User } from "../../database/entities/User";
import { Client } from "../../database/entities/Client";
import { AuthCode } from "../../database/entities/AuthCode";
import { RefreshToken } from "../../database/entities/RefreshToken";

function cleanArray(values?: string[] | null): string[] {
    if (!values) return [];
    return values.map((v) => v.trim()).filter(Boolean);
}

export class TypeOrmIdentityStore implements IdentityStore {
    constructor(private readonly dataSource: DataSource) {}

    public readonly users: IdentityStore["users"] = {
        findById: async (id) => {
            const entity = await this.dataSource.getRepository(User).findOneBy({ id });
            return entity ? this.toUserRecord(entity) : null;
        },
        findByUsername: async (username) => {
            const entity = await this.dataSource.getRepository(User).findOneBy({ username });
            return entity ? this.toUserRecord(entity) : null;
        },
        findByEmail: async (email) => {
            const normalized = email.trim().toLowerCase();
            const entity = await this.dataSource
                .getRepository(User)
                .findOneBy({ email: normalized });
            return entity ? this.toUserRecord(entity) : null;
        },
        create: async (input) => {
            const repo = this.dataSource.getRepository(User);
            const entity = repo.create({
                ...(input.id ? { id: input.id } : {}),
                username: input.username,
                email: input.email.trim().toLowerCase(),
                hsPassword: input.passwordHash,
            });
            const saved = await repo.save(entity);
            return this.toUserRecord(saved);
        },
    };

    public readonly clients: IdentityStore["clients"] = {
        findById: async (id) => {
            const entity = await this.dataSource.getRepository(Client).findOneBy({ id });
            return entity ? this.toClientRecord(entity) : null;
        },
        listAll: async () => {
            const entities = await this.dataSource.getRepository(Client).find();
            return entities.map((e) => this.toClientRecord(e));
        },
        upsert: async (client) => {
            const repo = this.dataSource.getRepository(Client);
            const entity = repo.create({
                id: client.id,
                name: client.name,
                secret: client.secretHash ?? null,
                is_public: client.isPublic,
                redirect_uris: cleanArray(client.redirectUris),
                allowed_scopes: cleanArray(client.allowedScopes),
                grant_types: cleanArray(client.grantTypes),
                default_audience: client.defaultAudience ?? null,
            });
            const saved = await repo.save(entity);
            return this.toClientRecord(saved);
        },
    };

    public readonly authCodes: IdentityStore["authCodes"] = {
        save: async (record) => {
            const repo = this.dataSource.getRepository(AuthCode);
            const entity = repo.create({
                code: record.code,
                user: { id: record.userId } as User,
                client: { id: record.clientId } as Client,
                redirect_uri: record.redirectUri,
                scope: cleanArray(record.scope),
                nonce: record.nonce ?? null,
                code_challenge: record.codeChallenge ?? null,
                code_challenge_method: record.codeChallengeMethod ?? null,
                expiresAt: record.expiresAt,
            });
            await repo.save(entity);
            return { ...record, scope: [...record.scope] };
        },
        consume: async (code) => {
            return this.dataSource.transaction(async (manager) => {
                const repo = manager.getRepository(AuthCode);
                const entity = await repo.findOne({
                    where: { code },
                    relations: ["user", "client"],
                });
                if (!entity) return null;
                const deleteResult = await repo.delete({ code });
                if (!deleteResult.affected) return null;
                return {
                    code: entity.code,
                    userId: entity.user.id,
                    clientId: entity.client.id,
                    redirectUri: entity.redirect_uri,
                    scope: cleanArray(entity.scope),
                    nonce: entity.nonce ?? undefined,
                    codeChallenge: entity.code_challenge ?? undefined,
                    codeChallengeMethod:
                        entity.code_challenge_method === "S256" ? "S256" : undefined,
                    expiresAt: new Date(entity.expiresAt),
                };
            });
        },
        deleteExpired: async (now = new Date()) => {
            const res = await this.dataSource
                .getRepository(AuthCode)
                .delete({ expiresAt: LessThanOrEqual(now) });
            return res.affected || 0;
        },
    };

    public readonly refreshTokens: IdentityStore["refreshTokens"] = {
        create: async (input) => {
            const repo = this.dataSource.getRepository(RefreshToken);
            const entity = repo.create({
                ...(input.id ? { id: input.id } : {}),
                user: { id: input.userId } as User,
                client: { id: input.clientId } as Client,
                scope: cleanArray(input.scope),
                audience: input.audience,
                expiresAt: input.expiresAt,
            });
            const saved = await repo.save(entity);
            return {
                id: saved.id,
                userId: input.userId,
                clientId: input.clientId,
                scope: cleanArray(saved.scope),
                audience: saved.audience,
                expiresAt: new Date(saved.expiresAt),
            };
        },
        consume: async (id) => {
            return this.dataSource.transaction(async (manager) => {
                const repo = manager.getRepository(RefreshToken);
                const entity = await repo.findOne({
                    where: { id },
                    relations: ["user", "client"],
                });
                if (!entity) return null;
                const deleteResult = await repo.delete({ id });
                if (!deleteResult.affected) return null;
                return this.toRefreshTokenRecord(entity);
            });
        },
        findById: async (id) => {
            const entity = await this.dataSource.getRepository(RefreshToken).findOne({
                where: { id },
                relations: ["user", "client"],
            });
            return entity ? this.toRefreshTokenRecord(entity) : null;
        },
        revoke: async (id) => {
            const res = await this.dataSource.getRepository(RefreshToken).delete({ id });
            return Boolean(res.affected && res.affected > 0);
        },
        deleteExpired: async (now = new Date()) => {
            const res = await this.dataSource
                .getRepository(RefreshToken)
                .delete({ expiresAt: LessThanOrEqual(now) });
            return res.affected || 0;
        },
    };

    public async ping(): Promise<boolean> {
        if (!this.dataSource.isInitialized) return false;
        await this.dataSource.query("SELECT 1");
        return true;
    }

    private toUserRecord(entity: User): UserRecord {
        return {
            id: entity.id,
            username: entity.username,
            email: entity.email,
            passwordHash: entity.hsPassword,
            createdAt: entity.createdAt ? new Date(entity.createdAt) : new Date(),
        };
    }

    private toClientRecord(entity: Client): ClientRecord {
        const grants = cleanArray(entity.grant_types) as GrantType[];
        return {
            id: entity.id,
            name: entity.name,
            secretHash: entity.secret ?? undefined,
            isPublic: Boolean(entity.is_public),
            redirectUris: cleanArray(entity.redirect_uris),
            allowedScopes: cleanArray(entity.allowed_scopes),
            grantTypes:
                grants.length > 0 ? grants : ["authorization_code", "refresh_token"],
            defaultAudience: entity.default_audience ?? undefined,
        };
    }

    private toRefreshTokenRecord(entity: RefreshToken): RefreshTokenRecord {
        return {
            id: entity.id,
            userId: entity.user.id,
            clientId: entity.client.id,
            scope: cleanArray(entity.scope),
            audience: entity.audience || "",
            expiresAt: new Date(entity.expiresAt),
        };
    }
}
