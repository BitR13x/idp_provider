import { Elysia } from "elysia";
import { config } from "../config";
import { TypeOrmIdentityStore } from "../adapters/typeorm/typeorm-store";
import { TokenService } from "../core/token.service";
import { AppDataSource } from "../database/ormconfig";
import { getDefaultKeyManager } from "../utils/keys";
import { createSessionPlugin } from "../modules/session.plugin";

export type session_payload = {
    sub: string;
    scope: string[];
    aud: string;
    iss: string;
    exp: number;
    iat: number;
};

function getLegacySessionDeps() {
    const store = new TypeOrmIdentityStore(AppDataSource);
    const tokenService = new TokenService(getDefaultKeyManager(), config);
    return { config, store, tokenService };
}

export const sessionPlugin = new Elysia({ name: "session" }).derive(
    { as: "scoped" },
    async ({ cookie }) => {
        const deps = getLegacySessionDeps();
        const plugin = createSessionPlugin(deps);
        void plugin;
        const { resolveSessionFromCookie } = await import("../modules/session.plugin");
        const user = await resolveSessionFromCookie(cookie, deps);
        return { user };
    }
);

export const isAuthenticated = new Elysia({ name: "isAuthenticated" })
    .use(sessionPlugin)
    .as("scoped")
    .onBeforeHandle(({ user, status }) => {
        if (!user) {
            return status(401, "You're not logged in!");
        }
    });
