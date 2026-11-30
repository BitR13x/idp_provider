import { Elysia } from "elysia";
import type { IdpContainer } from "../app";
import { resolveSessionFromCookie } from "./session.plugin";

function parseRequiredScopes(raw?: string): string[] {
    if (!raw) return [];
    return raw
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
}

function isApiNegotiation(request: Request, mode?: string): boolean {
    if (mode === "api") return true;
    const accept = (request.headers.get("accept") || "").toLowerCase();
    if (accept.includes("application/json") && !accept.includes("text/html")) {
        return true;
    }
    const xrw = request.headers.get("x-requested-with");
    return xrw === "XMLHttpRequest";
}

function reconstructUpstreamUrl(request: Request, rdQuery?: string): string | undefined {
    if (rdQuery) return rdQuery;
    const fwdHost = request.headers.get("x-forwarded-host")?.split(",")[0]?.trim();
    if (!fwdHost) return undefined;
    const fwdProto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() || "https";
    const fwdUri = request.headers.get("x-forwarded-uri") || "/";
    const safeUri = fwdUri.startsWith("/") ? fwdUri : `/${fwdUri}`;
    return `${fwdProto}://${fwdHost}${safeUri}`;
}

export function createForwardAuthPlugin(container: IdpContainer) {
    return new Elysia().get(
        "/auth/verify",
        async ({ request, query, cookie, set, status, redirect }) => {
            const q = (query || {}) as Record<string, string | undefined>;
            const requiredScopes = parseRequiredScopes(q.scope);

            // 1. Bearer token verification (M2M bots, CLI, APIs)
            const authHeader = request.headers.get("authorization");
            if (authHeader?.startsWith("Bearer ")) {
                const bearer = authHeader.slice(7).trim();
                try {
                    const verified = await container.tokenService.verifyAccessToken(
                        bearer,
                        q.audience || undefined
                    );

                    const user = await container.store.users.findById(verified.sub);
                    // Reject user-bound tokens when the underlying user account has been deleted
                    if (verified.sub !== verified.clientId && !user) {
                        return status(401, {
                            error: "invalid_token",
                            message: "Associated user no longer exists",
                        });
                    }

                    const missingScope = requiredScopes.some((s) => !verified.scope.includes(s));
                    if (missingScope) {
                        return status(403, {
                            error: "insufficient_scope",
                            message: "Token lacks required scope",
                        });
                    }

                    // Always set all five X-Auth-* headers so upstream proxies overwrite spoofed client headers
                    set.headers["X-Auth-User-Id"] = verified.sub;
                    set.headers["X-Auth-Client-Id"] = verified.clientId;
                    set.headers["X-Auth-Username"] = user?.username ?? "";
                    set.headers["X-Auth-Email"] = user?.email ?? "";
                    set.headers["X-Auth-Scopes"] = verified.scope.join(" ");

                    return {
                        authenticated: true,
                        sub: verified.sub,
                        scopes: verified.scope,
                    };
                } catch {
                    return status(401, {
                        error: "invalid_token",
                        message: "Invalid or expired Bearer token",
                    });
                }
            }

            // 2. Interactive browser session cookie verification
            const sessionUser = await resolveSessionFromCookie(cookie, container);
            if (sessionUser) {
                const sessionScopes = ["openid", "profile", "email"];
                const missingScope = requiredScopes.some((s) => !sessionScopes.includes(s));
                if (missingScope) {
                    return status(403, {
                        error: "insufficient_scope",
                        message: "Session lacks required scope",
                    });
                }

                set.headers["X-Auth-User-Id"] = sessionUser.id;
                set.headers["X-Auth-Client-Id"] = "";
                set.headers["X-Auth-Username"] = sessionUser.username;
                set.headers["X-Auth-Email"] = sessionUser.email;
                set.headers["X-Auth-Scopes"] = sessionScopes.join(" ");

                return {
                    authenticated: true,
                    sub: sessionUser.id,
                    username: sessionUser.username,
                };
            }

            // 3. Unauthenticated caller: 401 JSON for APIs, safe 302 login redirect for browsers
            if (isApiNegotiation(request, q.mode)) {
                return status(401, {
                    error: "unauthorized",
                    message: "Authentication required",
                });
            }

            const reqOrigin = new URL(request.url).origin;
            const candidateUrl = reconstructUpstreamUrl(request, q.rd);
            const safeReturnTo = await container.accountService.validateReturnTo(
                candidateUrl,
                reqOrigin
            );

            const publicOrigin = (() => {
                try {
                    return new URL(container.config.oidc.publicUrl).origin;
                } catch {
                    return reqOrigin;
                }
            })();

            const loginBase = reqOrigin === publicOrigin ? "" : publicOrigin;
            return redirect(`${loginBase}/login?return_to=${encodeURIComponent(safeReturnTo)}`);
        }
    );
}
