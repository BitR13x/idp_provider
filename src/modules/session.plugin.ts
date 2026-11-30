import { Elysia } from "elysia";
import type { IdpConfig } from "../config";
import type { IdentityStore, UserRecord } from "../core/ports";
import type { TokenService } from "../core/token.service";

export interface SessionDependencies {
    config: IdpConfig;
    store: IdentityStore;
    tokenService: TokenService;
}

export async function resolveSessionFromCookie(
    cookieBag: Record<string, any>,
    deps: SessionDependencies
): Promise<UserRecord | null> {
    const sessionCookie = cookieBag?.idp_session;
    const rawToken = sessionCookie?.value;

    if (!rawToken || typeof rawToken !== "string") {
        return null;
    }

    const verified = await deps.tokenService.verifySessionToken(rawToken);
    if (!verified) {
        clearSessionCookie(cookieBag, deps.config);
        return null;
    }

    const user = await deps.store.users.findById(verified.sub);
    if (!user) {
        clearSessionCookie(cookieBag, deps.config);
        return null;
    }

    return user;
}

export function setSessionCookie(
    cookieBag: Record<string, any>,
    token: string,
    config: IdpConfig
): void {
    cookieBag.idp_session.set({
        value: token,
        httpOnly: true,
        secure: config.oidc.cookie.secure,
        sameSite: "lax",
        path: "/",
        maxAge: config.oidc.jwt.sessionTtlSeconds,
        ...(config.oidc.cookie.domain ? { domain: config.oidc.cookie.domain } : {}),
    });
}

export function clearSessionCookie(cookieBag: Record<string, any>, config: IdpConfig): void {
    cookieBag.idp_session.set({
        value: "",
        httpOnly: true,
        secure: config.oidc.cookie.secure,
        sameSite: "lax",
        path: "/",
        maxAge: 0,
        ...(config.oidc.cookie.domain ? { domain: config.oidc.cookie.domain } : {}),
    });
}

export function createSessionPlugin(deps: SessionDependencies) {
    return new Elysia().derive({ as: "scoped" }, async ({ cookie }) => {
        const user = await resolveSessionFromCookie(cookie, deps);
        return { user };
    });
}
