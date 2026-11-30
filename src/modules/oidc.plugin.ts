import { Elysia } from "elysia";
import type { IdpConfig } from "../config";
import type { KeyManager } from "../core/keys";
import { OidcError, type OidcService } from "../core/oidc.service";
import type { IdentityStore } from "../core/ports";
import type { TokenService } from "../core/token.service";
import { clearSessionCookie, resolveSessionFromCookie } from "./session.plugin";

export interface OidcPluginDependencies {
    config: IdpConfig;
    store: IdentityStore;
    keyManager: KeyManager;
    tokenService: TokenService;
    oidcService: OidcService;
}

function coerceBody(body: unknown): Record<string, string> {
    if (!body) return {};
    if (typeof body === "string") {
        const trimmed = body.trim();
        if (trimmed.startsWith("{")) {
            try {
                return coerceBody(JSON.parse(trimmed));
            } catch {
                return {};
            }
        }
        const out: Record<string, string> = {};
        for (const [k, v] of new URLSearchParams(body).entries()) {
            out[k] = v;
        }
        return out;
    }
    if (typeof body === "object") {
        const out: Record<string, string> = {};
        for (const [k, v] of Object.entries(body as Record<string, unknown>)) {
            if (typeof v === "string") out[k] = v;
            else if (v !== undefined && v !== null) out[k] = String(v);
        }
        return out;
    }
    return {};
}

export function createOidcPlugin(deps: OidcPluginDependencies) {
    return new Elysia({ prefix: "/oidc" })
        .get("/.well-known/openid-configuration", () => deps.oidcService.getDiscoveryMetadata())
        .get("/.well-known/jwks.json", () => deps.keyManager.getJWKS())
        .get("/jwks.json", () => deps.keyManager.getJWKS())

        .get("/authorize", async ({ query, cookie, redirect, request, status }) => {
            const q = (query || {}) as Record<string, string | undefined>;
            if (!q.client_id || !q.redirect_uri) {
                return status(400, {
                    error: "invalid_request",
                    error_description: "client_id and redirect_uri are required",
                });
            }

            try {
                const user = await resolveSessionFromCookie(cookie, deps);
                const result = await deps.oidcService.authorize({
                    clientId: q.client_id,
                    redirectUri: q.redirect_uri,
                    responseType: q.response_type,
                    scope: q.scope,
                    state: q.state,
                    nonce: q.nonce,
                    codeChallenge: q.code_challenge,
                    codeChallengeMethod: q.code_challenge_method,
                    user,
                });

                if (result.type === "login_required") {
                    const reqUrl = new URL(request.url);
                    const relativeReturnTo = `${reqUrl.pathname}${reqUrl.search}`;
                    return redirect(`/login?return_to=${encodeURIComponent(relativeReturnTo)}`);
                }

                return redirect(result.redirectUrl);
            } catch (err) {
                if (err instanceof OidcError) {
                    return status(err.status as any, {
                        error: err.oauthError,
                        error_description: err.errorDescription,
                    });
                }
                return status(500, { error: "server_error" });
            }
        })

        .post("/token", async ({ body, headers, status, set }) => {
            const fields = coerceBody(body);
            try {
                set.headers["Cache-Control"] = "no-store";
                set.headers["Pragma"] = "no-cache";
                return await deps.oidcService.exchangeToken({
                    grantType: fields.grant_type,
                    clientId: fields.client_id,
                    clientSecret: fields.client_secret,
                    basicAuthHeader: headers.authorization,
                    code: fields.code,
                    redirectUri: fields.redirect_uri,
                    codeVerifier: fields.code_verifier,
                    refreshToken: fields.refresh_token,
                    scope: fields.scope,
                    resource: fields.resource,
                    apiAud: fields.api_aud,
                });
            } catch (err) {
                if (err instanceof OidcError) {
                    if (err.status === 401) {
                        set.headers["WWW-Authenticate"] = 'Basic realm="oidc"';
                    }
                    return status(err.status as any, {
                        error: err.oauthError,
                        error_description: err.errorDescription,
                    });
                }
                return status(500, { error: "server_error" });
            }
        })

        .get("/userinfo", async ({ headers, status }) => {
            const authHeader = headers.authorization;
            const bearer = authHeader?.startsWith("Bearer ") ? authHeader.slice(7).trim() : null;
            if (!bearer) {
                return status(401, {
                    error: "invalid_token",
                    message: "Missing Bearer token",
                });
            }

            try {
                return await deps.oidcService.getUserInfo(bearer);
            } catch (err) {
                if (err instanceof OidcError) {
                    return status(err.status as any, {
                        error: err.oauthError,
                        message: err.errorDescription,
                    });
                }
                return status(401, { error: "invalid_token" });
            }
        })

        .post("/introspect", async ({ body, headers, status }) => {
            const fields = coerceBody(body);
            if (!fields.token) {
                return status(400, {
                    error: "invalid_request",
                    error_description: "Missing token parameter",
                });
            }
            try {
                return await deps.oidcService.introspectToken({
                    token: fields.token,
                    clientId: fields.client_id,
                    clientSecret: fields.client_secret,
                    basicAuthHeader: headers.authorization,
                });
            } catch (err) {
                if (err instanceof OidcError) {
                    return status(err.status as any, {
                        error: err.oauthError,
                        error_description: err.errorDescription,
                    });
                }
                return status(500, { error: "server_error" });
            }
        })

        .post("/revoke", async ({ body, headers, status }) => {
            const fields = coerceBody(body);
            if (!fields.token) {
                return status(400, {
                    error: "invalid_request",
                    error_description: "Missing token parameter",
                });
            }
            try {
                await deps.oidcService.revokeToken({
                    token: fields.token,
                    clientId: fields.client_id,
                    clientSecret: fields.client_secret,
                    basicAuthHeader: headers.authorization,
                });
                return { revoked: true };
            } catch (err) {
                if (err instanceof OidcError) {
                    return status(err.status as any, {
                        error: err.oauthError,
                        error_description: err.errorDescription,
                    });
                }
                return status(500, { error: "server_error" });
            }
        })

        .get("/end_session", async ({ query, cookie, redirect }) => {
            clearSessionCookie(cookie, deps.config);
            const q = (query || {}) as Record<string, string | undefined>;
            const target = await deps.oidcService.resolveLogoutRedirect(
                q.post_logout_redirect_uri,
                q.client_id,
                q.state,
                q.id_token_hint
            );
            return redirect(target);
        })

        .post("/end_session", async ({ body, query, cookie, redirect }) => {
            clearSessionCookie(cookie, deps.config);
            const fields = coerceBody(body);
            const q = (query || {}) as Record<string, string | undefined>;
            const target = await deps.oidcService.resolveLogoutRedirect(
                fields.post_logout_redirect_uri || q.post_logout_redirect_uri,
                fields.client_id || q.client_id,
                fields.state || q.state,
                fields.id_token_hint || q.id_token_hint
            );
            return redirect(target);
        });
}
