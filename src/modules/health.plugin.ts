import { Elysia } from "elysia";
import type { KeyManager } from "../core/keys";
import type { IdentityStore } from "../core/ports";

export function createHealthPlugin(deps: { store: IdentityStore; keyManager: KeyManager }) {
    return new Elysia()
        .get("/healthz", () => ({ status: "ok" }))
        .get("/readyz", async ({ status }) => {
            const keysReady = deps.keyManager.isInitialized();
            const dbReady = await deps.store.ping().catch(() => false);
            if (!keysReady || !dbReady) {
                return status(503, {
                    status: "not_ready",
                    keys: keysReady,
                    database: dbReady,
                });
            }
            return { status: "ok", keys: true, database: true };
        });
}
