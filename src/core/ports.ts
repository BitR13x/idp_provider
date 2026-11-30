import type { GrantType } from "../config";

export interface UserRecord {
    id: string;
    username: string;
    email: string;
    passwordHash: string;
    createdAt: Date;
}

export interface ClientRecord {
    id: string;
    name: string;
    secretHash?: string;
    isPublic: boolean;
    redirectUris: string[];
    allowedScopes: string[];
    grantTypes: GrantType[];
    defaultAudience?: string;
}

export interface AuthCodeRecord {
    code: string;
    userId: string;
    clientId: string;
    redirectUri: string;
    scope: string[];
    nonce?: string;
    codeChallenge?: string;
    codeChallengeMethod?: "S256";
    expiresAt: Date;
}

export interface RefreshTokenRecord {
    id: string;
    userId: string;
    clientId: string;
    scope: string[];
    audience: string;
    expiresAt: Date;
}

export interface IdentityStore {
    users: {
        findById(id: string): Promise<UserRecord | null>;
        findByUsername(username: string): Promise<UserRecord | null>;
        findByEmail(email: string): Promise<UserRecord | null>;
        create(input: Omit<UserRecord, "id" | "createdAt"> & { id?: string }): Promise<UserRecord>;
    };
    clients: {
        findById(id: string): Promise<ClientRecord | null>;
        listAll(): Promise<ClientRecord[]>;
        upsert(client: ClientRecord): Promise<ClientRecord>;
    };
    authCodes: {
        save(record: AuthCodeRecord): Promise<AuthCodeRecord>;
        consume(code: string): Promise<AuthCodeRecord | null>;
        deleteExpired(now?: Date): Promise<number>;
    };
    refreshTokens: {
        create(input: Omit<RefreshTokenRecord, "id"> & { id?: string }): Promise<RefreshTokenRecord>;
        consume(id: string): Promise<RefreshTokenRecord | null>;
        findById(id: string): Promise<RefreshTokenRecord | null>;
        revoke(id: string): Promise<boolean>;
        deleteExpired(now?: Date): Promise<number>;
    };
    ping(): Promise<boolean>;
}
