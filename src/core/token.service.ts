import * as jose from "jose";
import type { IdpConfig } from "../config";
import type { KeyManager } from "./keys";
import type { UserRecord } from "./ports";

export interface VerifiedAccessToken {
    sub: string;
    clientId: string;
    scope: string[];
    aud: string | string[];
    iss: string;
    exp: number;
    iat: number;
}

export interface VerifiedSessionToken {
    sub: string;
    username: string;
    email: string;
    exp: number;
    iat: number;
}

export class TokenService {
    private readonly sessionSecretBytes: Uint8Array;

    constructor(
        private readonly keyManager: KeyManager,
        private readonly config: IdpConfig
    ) {
        this.sessionSecretBytes = new TextEncoder().encode(config.oidc.jwt.sessionSecret);
    }

    public async issueAccessToken(input: {
        sub: string;
        clientId: string;
        scope: string[];
        audience: string;
    }): Promise<string> {
        const { privateKey, kid, alg } = this.keyManager.getSigningKey();
        return new jose.SignJWT({
            sub: input.sub,
            client_id: input.clientId,
            scope: input.scope.filter(Boolean).join(" "),
            aud: input.audience,
            iss: this.config.oidc.issuer,
        })
            .setProtectedHeader({ alg, kid, typ: "at+jwt" })
            .setIssuedAt()
            .setExpirationTime(`${this.config.oidc.jwt.accessTokenTtlSeconds}s`)
            .sign(privateKey);
    }

    public async issueIdToken(input: {
        user: UserRecord;
        clientId: string;
        scope: string[];
        nonce?: string;
    }): Promise<string> {
        const { privateKey, kid, alg } = this.keyManager.getSigningKey();
        const claims: Record<string, unknown> = {
            sub: input.user.id,
            aud: input.clientId,
            iss: this.config.oidc.issuer,
        };

        if (input.nonce) {
            claims.nonce = input.nonce;
        }
        if (input.scope.includes("profile")) {
            claims.name = input.user.username;
            claims.preferred_username = input.user.username;
        }
        if (input.scope.includes("email")) {
            claims.email = input.user.email;
            claims.email_verified = true;
        }

        return new jose.SignJWT(claims)
            .setProtectedHeader({ alg, kid, typ: "JWT" })
            .setIssuedAt()
            .setExpirationTime(`${this.config.oidc.jwt.idTokenTtlSeconds}s`)
            .sign(privateKey);
    }

    public async verifyAccessToken(
        token: string,
        expectedAudience?: string
    ): Promise<VerifiedAccessToken> {
        const unverifiedHeader = jose.decodeProtectedHeader(token);
        if (unverifiedHeader.typ !== "at+jwt") {
            throw new Error("Invalid token type: expected at+jwt");
        }

        const verifyKey = await this.keyManager.getVerificationKey(unverifiedHeader.kid);
        const { payload, protectedHeader } = await jose.jwtVerify(token, verifyKey, {
            algorithms: ["RS256"],
            issuer: this.config.oidc.issuer,
            ...(expectedAudience ? { audience: expectedAudience } : {}),
        });

        if (protectedHeader.typ !== "at+jwt" || typeof payload.sub !== "string") {
            throw new Error("Invalid access token claims");
        }

        const rawScope = payload.scope;
        const scope =
            typeof rawScope === "string"
                ? rawScope.split(" ").filter(Boolean)
                : Array.isArray(rawScope)
                  ? rawScope.map(String)
                  : [];

        return {
            sub: payload.sub,
            clientId: typeof payload.client_id === "string" ? payload.client_id : "",
            scope,
            aud: (payload.aud as string | string[]) ?? "",
            iss: payload.iss ?? this.config.oidc.issuer,
            exp: payload.exp ?? 0,
            iat: payload.iat ?? 0,
        };
    }

    public async verifyIdTokenHint(
        idTokenHint: string
    ): Promise<{ sub: string; clientId: string } | null> {
        try {
            const header = jose.decodeProtectedHeader(idTokenHint);
            if (header.typ !== "JWT") {
                return null;
            }
            const verifyKey = await this.keyManager.getVerificationKey(header.kid);
            const { payload, protectedHeader } = await jose.jwtVerify(idTokenHint, verifyKey, {
                algorithms: ["RS256"],
                issuer: this.config.oidc.issuer,
                // OIDC RP-Initiated Logout 1.0 §2: previously issued (expired) ID tokens MUST be accepted
                clockTolerance: 10 * 365 * 24 * 3600,
            });
            if (protectedHeader.typ !== "JWT" || typeof payload.sub !== "string") {
                return null;
            }
            const aud = Array.isArray(payload.aud) ? payload.aud[0] : payload.aud;
            if (typeof aud !== "string" || !aud) {
                return null;
            }
            return { sub: payload.sub, clientId: aud };
        } catch {
            return null;
        }
    }

    public async issueSessionToken(user: UserRecord): Promise<string> {
        return new jose.SignJWT({
            sub: user.id,
            username: user.username,
            email: user.email,
            iss: this.config.oidc.issuer,
        })
            .setProtectedHeader({ alg: "HS256", typ: "idp+session" })
            .setIssuedAt()
            .setExpirationTime(`${this.config.oidc.jwt.sessionTtlSeconds}s`)
            .sign(this.sessionSecretBytes);
    }

    public async verifySessionToken(token: string): Promise<VerifiedSessionToken | null> {
        try {
            const { payload, protectedHeader } = await jose.jwtVerify(
                token,
                this.sessionSecretBytes,
                {
                    algorithms: ["HS256"],
                    issuer: this.config.oidc.issuer,
                }
            );
            if (protectedHeader.typ !== "idp+session" || typeof payload.sub !== "string") {
                return null;
            }
            return {
                sub: payload.sub,
                username: typeof payload.username === "string" ? payload.username : "",
                email: typeof payload.email === "string" ? payload.email : "",
                exp: payload.exp ?? 0,
                iat: payload.iat ?? 0,
            };
        } catch {
            return null;
        }
    }
}
