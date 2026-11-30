import { v4 as uuidv4 } from "uuid";
import type { GrantType, IdpConfig } from "../config";
import { logger } from "../utils/logger";
import { constantTimeEqual, verifyPkceS256, verifySecretTimingSafe } from "./crypto";
import type { KeyManager } from "./keys";
import type { ClientRecord, IdentityStore, UserRecord } from "./ports";
import type { TokenService } from "./token.service";

export class OidcError extends Error {
    constructor(
        public readonly oauthError: string,
        public readonly errorDescription: string,
        public readonly status: number = 400
    ) {
        super(errorDescription);
        this.name = "OidcError";
    }
}

export interface AuthorizeInput {
    clientId: string;
    redirectUri: string;
    responseType?: string;
    scope?: string;
    state?: string;
    nonce?: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
    user: UserRecord | null;
}

export type AuthorizeResult =
    | { type: "login_required" }
    | { type: "redirect"; redirectUrl: string; code: string };

export interface TokenExchangeInput {
    grantType?: string;
    clientId?: string;
    clientSecret?: string;
    basicAuthHeader?: string;
    code?: string;
    redirectUri?: string;
    codeVerifier?: string;
    refreshToken?: string;
    scope?: string;
    resource?: string;
    apiAud?: string;
}

export interface TokenResponse {
    access_token: string;
    token_type: "Bearer";
    expires_in: number;
    scope: string;
    id_token?: string;
    refresh_token?: string;
}

function decodeFormComponent(value: string): string {
    return decodeURIComponent(value.replace(/\+/g, "%20"));
}

function parseBasicCredentials(header: string): { clientId: string; clientSecret: string } {
    const match = /^Basic\s+(.+)$/i.exec(header.trim());
    if (!match) {
        throw new OidcError("invalid_client", "Invalid Authorization header scheme", 401);
    }
    let decoded: string;
    try {
        decoded = Buffer.from(match[1].trim(), "base64").toString("utf8");
    } catch {
        throw new OidcError("invalid_client", "Malformed base64 credentials", 401);
    }
    const colonIdx = decoded.indexOf(":");
    if (colonIdx < 0) {
        throw new OidcError("invalid_client", "Malformed Basic credentials", 401);
    }
    try {
        return {
            clientId: decodeFormComponent(decoded.slice(0, colonIdx)),
            clientSecret: decodeFormComponent(decoded.slice(colonIdx + 1)),
        };
    } catch {
        throw new OidcError("invalid_client", "Malformed URL-encoded Basic credentials", 401);
    }
}

function parseScopes(raw?: string): string[] {
    if (!raw) return [];
    return raw
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean);
}

export class OidcService {
    constructor(
        private readonly store: IdentityStore,
        private readonly tokenService: TokenService,
        private readonly keyManager: KeyManager,
        private readonly config: IdpConfig
    ) {}

    public getDiscoveryMetadata(): Record<string, unknown> {
        const issuer = this.config.oidc.issuer;
        return {
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            userinfo_endpoint: `${issuer}/userinfo`,
            jwks_uri: `${issuer}/.well-known/jwks.json`,
            introspection_endpoint: `${issuer}/introspect`,
            revocation_endpoint: `${issuer}/revoke`,
            end_session_endpoint: `${issuer}/end_session`,
            response_types_supported: ["code"],
            subject_types_supported: ["public"],
            id_token_signing_alg_values_supported: ["RS256"],
            grant_types_supported: [
                "authorization_code",
                "refresh_token",
                "client_credentials",
            ],
            token_endpoint_auth_methods_supported: [
                "client_secret_basic",
                "client_secret_post",
                "none",
            ],
            code_challenge_methods_supported: ["S256"],
            scopes_supported: ["openid", "profile", "email", "offline_access"],
            claims_supported: ["sub", "iss", "aud", "exp", "iat", "name", "preferred_username", "email", "email_verified"],
        };
    }

    public async authorize(input: AuthorizeInput): Promise<AuthorizeResult> {
        const client = await this.store.clients.findById(input.clientId);
        if (!client) {
            throw new OidcError("invalid_client", "Invalid client_id", 400);
        }

        if (!client.redirectUris.includes(input.redirectUri)) {
            throw new OidcError("invalid_request", "Invalid redirect_uri", 400);
        }

        if (input.responseType && input.responseType !== "code") {
            throw new OidcError(
                "unsupported_response_type",
                "Only response_type=code is supported",
                400
            );
        }

        const rawScopes = parseScopes(input.scope);
        const requestedScopes = rawScopes.length > 0 ? rawScopes : ["openid"];
        const scopesAllowed = requestedScopes.every(
            (s) => client.allowedScopes.includes(s) || s === "default" || s === "openid"
        );
        if (!scopesAllowed) {
            logger.audit("Authorization Failed", "Unknown", {
                reason: "Invalid Scope",
                scope: input.scope,
            });
            throw new OidcError("invalid_scope", "Invalid scope", 400);
        }

        let codeChallengeMethod: "S256" | undefined;
        if (client.isPublic && !input.codeChallenge) {
            throw new OidcError(
                "invalid_request",
                "PKCE code_challenge is required for public clients",
                400
            );
        }
        if (input.codeChallenge) {
            const method = input.codeChallengeMethod || "S256";
            if (method !== "S256") {
                throw new OidcError(
                    "invalid_request",
                    "Only code_challenge_method=S256 is supported",
                    400
                );
            }
            codeChallengeMethod = "S256";
        }

        if (!input.user) {
            return { type: "login_required" };
        }

        const code = uuidv4();
        await this.store.authCodes.save({
            code,
            userId: input.user.id,
            clientId: client.id,
            redirectUri: input.redirectUri,
            scope: requestedScopes,
            nonce: input.nonce,
            codeChallenge: input.codeChallenge,
            codeChallengeMethod,
            expiresAt: new Date(Date.now() + 10 * 60 * 1000),
        });

        logger.audit("Authorization Granted", input.user.id, {
            client_id: client.id,
            scope: requestedScopes,
        });

        const redirectUrl = new URL(input.redirectUri);
        redirectUrl.searchParams.set("code", code);
        if (input.state) {
            redirectUrl.searchParams.set("state", input.state);
        }

        return {
            type: "redirect",
            redirectUrl: redirectUrl.toString(),
            code,
        };
    }

    public async exchangeToken(input: TokenExchangeInput): Promise<TokenResponse> {
        const client = await this.authenticateClient(input);

        const inferredGrant: GrantType | undefined = input.grantType
            ? (input.grantType as GrantType)
            : input.code
              ? "authorization_code"
              : input.refreshToken
                ? "refresh_token"
                : undefined;

        if (
            !inferredGrant ||
            (inferredGrant !== "authorization_code" &&
                inferredGrant !== "refresh_token" &&
                inferredGrant !== "client_credentials")
        ) {
            throw new OidcError("unsupported_grant_type", "Unsupported grant_type", 400);
        }

        if (inferredGrant === "client_credentials" && client.isPublic) {
            throw new OidcError(
                "unauthorized_client",
                "Public clients cannot use client_credentials",
                400
            );
        }

        if (!client.grantTypes.includes(inferredGrant)) {
            throw new OidcError(
                "unauthorized_client",
                `Client is not authorized for grant_type '${inferredGrant}'`,
                400
            );
        }

        if (inferredGrant === "client_credentials") {
            const requested = parseScopes(input.scope);
            const grantedScopes =
                requested.length > 0 ? requested : [...client.allowedScopes];
            const validScopes = grantedScopes.every((s) => client.allowedScopes.includes(s));
            if (!validScopes) {
                throw new OidcError("invalid_scope", "Requested scope is not allowed", 400);
            }

            const audience =
                input.resource ||
                input.apiAud ||
                client.defaultAudience ||
                this.config.oidc.issuer;

            const accessToken = await this.tokenService.issueAccessToken({
                sub: client.id,
                clientId: client.id,
                scope: grantedScopes,
                audience,
            });

            logger.audit("M2M Token Issued", client.id, { client_id: client.id });
            return {
                access_token: accessToken,
                token_type: "Bearer",
                expires_in: this.config.oidc.jwt.accessTokenTtlSeconds,
                scope: grantedScopes.join(" "),
            };
        }

        let user: UserRecord | null = null;
        let scopes: string[] = [];
        let nonce: string | undefined;
        let audience =
            input.resource ||
            input.apiAud ||
            client.defaultAudience ||
            this.config.oidc.issuer;

        if (inferredGrant === "authorization_code") {
            if (!input.code) {
                throw new OidcError("invalid_request", "Missing authorization code", 400);
            }
            const authCode = await this.store.authCodes.consume(input.code);
            if (!authCode) {
                throw new OidcError("invalid_grant", "Invalid authorization code", 400);
            }
            if (authCode.clientId !== client.id) {
                throw new OidcError("invalid_grant", "Code does not belong to client", 400);
            }
            if (authCode.expiresAt <= new Date()) {
                throw new OidcError("invalid_grant", "Authorization code expired", 400);
            }
            if (
                authCode.redirectUri &&
                (!input.redirectUri || input.redirectUri !== authCode.redirectUri)
            ) {
                throw new OidcError("invalid_grant", "redirect_uri mismatch", 400);
            }
            if (authCode.codeChallenge || client.isPublic) {
                if (
                    !input.codeVerifier ||
                    !authCode.codeChallenge ||
                    !verifyPkceS256(input.codeVerifier, authCode.codeChallenge)
                ) {
                    throw new OidcError("invalid_grant", "Invalid PKCE code_verifier", 400);
                }
            }

            user = await this.store.users.findById(authCode.userId);
            scopes = authCode.scope.length > 0 ? authCode.scope : ["openid"];
            nonce = authCode.nonce;
        } else {
            if (!input.refreshToken) {
                throw new OidcError("invalid_request", "Missing refresh_token", 400);
            }
            const tokenRecord = await this.store.refreshTokens.consume(input.refreshToken);
            if (!tokenRecord) {
                throw new OidcError("invalid_grant", "Invalid refresh token", 400);
            }
            if (tokenRecord.clientId !== client.id) {
                throw new OidcError("invalid_grant", "Refresh token does not belong to client", 400);
            }
            if (tokenRecord.expiresAt <= new Date()) {
                throw new OidcError("invalid_grant", "Refresh token expired", 400);
            }
            user = await this.store.users.findById(tokenRecord.userId);
            scopes = tokenRecord.scope;
            if (!input.resource && !input.apiAud && tokenRecord.audience) {
                audience = tokenRecord.audience;
            }
        }

        if (!user) {
            throw new OidcError("invalid_grant", "Associated user no longer exists", 400);
        }

        const [accessToken, idToken, newRefresh] = await Promise.all([
            this.tokenService.issueAccessToken({
                sub: user.id,
                clientId: client.id,
                scope: scopes,
                audience,
            }),
            this.tokenService.issueIdToken({
                user,
                clientId: client.id,
                scope: scopes,
                nonce,
            }),
            this.store.refreshTokens.create({
                userId: user.id,
                clientId: client.id,
                scope: scopes,
                audience,
                expiresAt: new Date(
                    Date.now() + this.config.oidc.jwt.refreshTokenTtlSeconds * 1000
                ),
            }),
        ]);

        logger.audit("Token Issued", user.id, { client_id: client.id });

        return {
            access_token: accessToken,
            id_token: idToken,
            refresh_token: newRefresh.id,
            token_type: "Bearer",
            expires_in: this.config.oidc.jwt.accessTokenTtlSeconds,
            scope: scopes.join(" "),
        };
    }

    public async getUserInfo(bearerToken: string): Promise<Record<string, unknown>> {
        let verified;
        try {
            verified = await this.tokenService.verifyAccessToken(bearerToken);
        } catch {
            throw new OidcError("invalid_token", "Invalid or expired access token", 401);
        }

        const user = await this.store.users.findById(verified.sub);
        if (!user) {
            throw new OidcError("invalid_token", "User not found", 404);
        }

        const claims: Record<string, unknown> = {
            sub: user.id,
        };
        if (verified.scope.includes("profile")) {
            claims.name = user.username;
            claims.preferred_username = user.username;
        }
        if (verified.scope.includes("email")) {
            claims.email = user.email;
            claims.email_verified = true;
        }
        return claims;
    }

    public async introspectToken(input: {
        token: string;
        clientId?: string;
        clientSecret?: string;
        basicAuthHeader?: string;
    }): Promise<{ active: boolean; [k: string]: unknown }> {
        const client = await this.authenticateClient(input);

        try {
            const verified = await this.tokenService.verifyAccessToken(input.token);
            return {
                active: true,
                sub: verified.sub,
                client_id: verified.clientId,
                scope: verified.scope.join(" "),
                aud: verified.aud,
                iss: verified.iss,
                exp: verified.exp,
                iat: verified.iat,
                token_type: "Bearer",
            };
        } catch {
            // Fall through to refresh token check
        }

        const rt = await this.store.refreshTokens.findById(input.token);
        if (rt && rt.clientId === client.id && rt.expiresAt > new Date()) {
            return {
                active: true,
                sub: rt.userId,
                client_id: rt.clientId,
                scope: rt.scope.join(" "),
                aud: rt.audience,
                exp: Math.floor(rt.expiresAt.getTime() / 1000),
                token_type: "refresh_token",
            };
        }

        return { active: false };
    }

    public async revokeToken(input: {
        token: string;
        clientId?: string;
        clientSecret?: string;
        basicAuthHeader?: string;
    }): Promise<void> {
        const client = await this.authenticateClient(input);
        const rt = await this.store.refreshTokens.findById(input.token);
        if (rt && rt.clientId === client.id) {
            await this.store.refreshTokens.revoke(input.token);
        }
    }

    public async resolveLogoutRedirect(
        postLogoutRedirectUri?: string,
        clientId?: string,
        state?: string,
        idTokenHint?: string
    ): Promise<string> {
        let effectiveClientId = clientId;

        if (idTokenHint) {
            const hinted = await this.tokenService.verifyIdTokenHint(idTokenHint);
            if (!hinted) {
                return "/login";
            }
            if (effectiveClientId && effectiveClientId !== hinted.clientId) {
                return "/login";
            }
            effectiveClientId = hinted.clientId;
        }

        if (!postLogoutRedirectUri || /[\x00-\x1f\x7f]/.test(postLogoutRedirectUri)) {
            return "/login";
        }

        let allowed = false;
        if (
            postLogoutRedirectUri.startsWith("/") &&
            !postLogoutRedirectUri.startsWith("//") &&
            !postLogoutRedirectUri.startsWith("/\\")
        ) {
            allowed = true;
        } else if (effectiveClientId) {
            let parsedTarget: URL | null = null;
            try {
                parsedTarget = new URL(postLogoutRedirectUri);
            } catch {
                return "/login";
            }
            if (
                (parsedTarget.protocol !== "http:" && parsedTarget.protocol !== "https:") ||
                parsedTarget.username ||
                parsedTarget.password
            ) {
                return "/login";
            }

            const client = await this.store.clients.findById(effectiveClientId);
            if (client) {
                allowed = client.redirectUris.some((uri) => {
                    if (uri === postLogoutRedirectUri) return true;
                    try {
                        return new URL(uri).origin === parsedTarget!.origin;
                    } catch {
                        return false;
                    }
                });
            }
        }

        if (!allowed) {
            return "/login";
        }

        if (!state) return postLogoutRedirectUri;
        if (postLogoutRedirectUri.startsWith("/")) {
            const sep = postLogoutRedirectUri.includes("?") ? "&" : "?";
            return `${postLogoutRedirectUri}${sep}state=${encodeURIComponent(state)}`;
        }
        const url = new URL(postLogoutRedirectUri);
        url.searchParams.set("state", state);
        return url.toString();
    }

    private async authenticateClient(input: {
        clientId?: string;
        clientSecret?: string;
        basicAuthHeader?: string;
    }): Promise<ClientRecord> {
        let clientId = input.clientId;
        let clientSecret = input.clientSecret;

        if (input.basicAuthHeader) {
            const parsed = parseBasicCredentials(input.basicAuthHeader);
            if (clientId && clientId !== parsed.clientId) {
                throw new OidcError(
                    "invalid_client",
                    "Conflicting client_id in Authorization header and body",
                    401
                );
            }
            clientId = parsed.clientId;
            clientSecret = parsed.clientSecret;
        }

        if (!clientId) {
            throw new OidcError("invalid_client", "Missing client_id", 401);
        }

        const client = await this.store.clients.findById(clientId);
        if (!client) {
            await verifySecretTimingSafe(undefined, clientSecret || "missing");
            logger.audit("Token Exchange Failed", "System", {
                reason: "Unknown Client",
                client_id: clientId,
            });
            throw new OidcError("invalid_client", "Invalid client credentials", 401);
        }

        if (client.isPublic && !client.secretHash) {
            return client;
        }

        if (!clientSecret || !client.secretHash) {
            await verifySecretTimingSafe(undefined, clientSecret || "missing");
            logger.audit("Token Exchange Failed", "System", {
                reason: "Missing Client Secret",
                client_id: clientId,
            });
            throw new OidcError("invalid_client", "Invalid client credentials", 401);
        }

        let secretValid = false;
        if (client.secretHash.startsWith("$argon2")) {
            secretValid = await verifySecretTimingSafe(client.secretHash, clientSecret);
        } else {
            await verifySecretTimingSafe(undefined, clientSecret);
            secretValid = constantTimeEqual(client.secretHash, clientSecret);
        }

        if (!secretValid) {
            logger.audit("Token Exchange Failed", "System", {
                reason: "Invalid Client Credentials",
                client_id: clientId,
            });
            throw new OidcError("invalid_client", "Invalid client credentials", 401);
        }

        return client;
    }
}
