import { Elysia } from "elysia";
import * as jose from "jose";

export interface GuardOptions {
    issuer: string;
    audience?: string;
    requiredScopes?: string[];
    jwksUri?: string;
    jwks?: { keys: jose.JWK[] };
}

export interface VerifiedPrincipal {
    sub: string;
    clientId: string;
    scopes: string[];
    aud: string | string[];
    iss: string;
}

export class GuardError extends Error {
    constructor(
        public readonly status: 401 | 403,
        public readonly code: "invalid_token" | "insufficient_scope",
        message: string
    ) {
        super(message);
        this.name = "GuardError";
    }
}

function buildKeyResolver(options: GuardOptions) {
    if (options.jwks) {
        return jose.createLocalJWKSet(options.jwks);
    }
    const uri = options.jwksUri || `${options.issuer.replace(/\/$/, "")}/.well-known/jwks.json`;
    return jose.createRemoteJWKSet(new URL(uri));
}

export async function verifyBearerRequest(
    request: Request,
    options: GuardOptions,
    cachedResolver?: ReturnType<typeof buildKeyResolver>
): Promise<VerifiedPrincipal> {
    const authHeader = request.headers.get("authorization");
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        throw new GuardError(401, "invalid_token", "Missing Bearer token");
    }

    const token = authHeader.slice(7).trim();
    if (!token) {
        throw new GuardError(401, "invalid_token", "Empty Bearer token");
    }

    let header: jose.ProtectedHeaderParameters;
    try {
        header = jose.decodeProtectedHeader(token);
    } catch {
        throw new GuardError(401, "invalid_token", "Malformed JWT header");
    }

    if (header.typ !== "at+jwt") {
        throw new GuardError(401, "invalid_token", "Expected at+jwt access token");
    }

    const resolver = cachedResolver ?? buildKeyResolver(options);
    let payload: jose.JWTPayload;
    try {
        const verified = await jose.jwtVerify(token, resolver, {
            algorithms: ["RS256"],
            issuer: options.issuer,
            ...(options.audience ? { audience: options.audience } : {}),
        });
        payload = verified.payload;
    } catch {
        throw new GuardError(401, "invalid_token", "Token verification failed");
    }

    if (typeof payload.sub !== "string" || !payload.sub) {
        throw new GuardError(401, "invalid_token", "Token missing subject");
    }

    const rawScope = payload.scope;
    const scopes =
        typeof rawScope === "string"
            ? rawScope.split(/\s+/).filter(Boolean)
            : Array.isArray(rawScope)
              ? rawScope.map(String)
              : [];

    if (options.requiredScopes && options.requiredScopes.length > 0) {
        const missing = options.requiredScopes.some((req) => !scopes.includes(req));
        if (missing) {
            throw new GuardError(
                403,
                "insufficient_scope",
                `Missing required scope: ${options.requiredScopes.join(" ")}`
            );
        }
    }

    return {
        sub: payload.sub,
        clientId: typeof payload.client_id === "string" ? payload.client_id : "",
        scopes,
        aud: (payload.aud as string | string[]) ?? "",
        iss: payload.iss ?? options.issuer,
    };
}

export function createAuthGuard(options: GuardOptions) {
    const resolver = buildKeyResolver(options);

    return new Elysia().resolve({ as: "scoped" }, async ({ request, status, set }) => {
        try {
            const auth = await verifyBearerRequest(request, options, resolver);
            return { auth };
        } catch (err) {
            if (err instanceof GuardError) {
                set.headers["WWW-Authenticate"] = `Bearer error="${err.code}"`;
                return status(err.status, {
                    error: err.code,
                    message: err.message,
                });
            }
            set.headers["WWW-Authenticate"] = 'Bearer error="invalid_token"';
            return status(401, {
                error: "invalid_token",
                message: "Unauthorized",
            });
        }
    });
}
