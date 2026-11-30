import { Elysia, type AnyElysia } from "elysia";
import { swagger } from "@elysiajs/swagger";
import type { DataSource } from "typeorm";
import { loadConfig, type DeepPartial, type IdpConfig } from "./config";
import { bootstrapIdentityStore } from "./config/bootstrap";
import { InMemoryIdentityStore } from "./adapters/memory/memory-store";
import { createDataSource } from "./adapters/typeorm/datasource";
import { TypeOrmIdentityStore } from "./adapters/typeorm/typeorm-store";
import { AccountService } from "./core/account.service";
import { KeyManager } from "./core/keys";
import { OidcService } from "./core/oidc.service";
import type { IdentityStore } from "./core/ports";
import { TokenService } from "./core/token.service";
import { createForwardAuthPlugin } from "./modules/forward-auth.plugin";
import { createHealthPlugin } from "./modules/health.plugin";
import { createOidcPlugin } from "./modules/oidc.plugin";
import { createUiPlugin } from "./modules/ui.plugin";

export interface IdpContainer {
    config: IdpConfig;
    store: IdentityStore;
    keyManager: KeyManager;
    tokenService: TokenService;
    accountService: AccountService;
    oidcService: OidcService;
    close: () => Promise<void>;
}

export interface CreateIdpAppOptions {
    config?: DeepPartial<IdpConfig>;
    env?: Record<string, string | undefined>;
    store?: IdentityStore;
    keyManager?: KeyManager;
    enableUi?: boolean;
    enableOidc?: boolean;
    enableForwardAuth?: boolean;
    enableSwagger?: boolean;
}

export async function createIdpApp(
    options: CreateIdpAppOptions = {}
): Promise<{ app: AnyElysia; container: IdpContainer }> {
    const resolvedConfig = loadConfig(options.env ?? process.env, options.config);

    let ownedDataSource: DataSource | null = null;
    let store: IdentityStore;
    if (options.store) {
        store = options.store;
    } else if (resolvedConfig.database.type === "memory") {
        store = new InMemoryIdentityStore();
    } else {
        ownedDataSource = createDataSource(resolvedConfig.database);
        await ownedDataSource.initialize();
        store = new TypeOrmIdentityStore(ownedDataSource);
    }

    const keyManager =
        options.keyManager ??
        new KeyManager({
            ...resolvedConfig.oidc.keys,
            kid: resolvedConfig.oidc.jwt.kid,
        });
    if (!keyManager.isInitialized()) {
        await keyManager.initialize();
    }

    await bootstrapIdentityStore(store, resolvedConfig);

    const tokenService = new TokenService(keyManager, resolvedConfig);
    const accountService = new AccountService(store, resolvedConfig);
    const oidcService = new OidcService(store, tokenService, keyManager, resolvedConfig);

    const container: IdpContainer = {
        config: resolvedConfig,
        store,
        keyManager,
        tokenService,
        accountService,
        oidcService,
        close: async () => {
            if (ownedDataSource?.isInitialized) {
                await ownedDataSource.destroy();
            }
        },
    };

    let app: AnyElysia = new Elysia().use(createHealthPlugin(container));

    if (options.enableSwagger ?? resolvedConfig.env !== "test") {
        app = app.use(swagger());
    }
    if (options.enableUi !== false) {
        app = app.use(createUiPlugin(container));
    }
    if (options.enableOidc !== false) {
        app = app.use(createOidcPlugin(container));
    }
    if (options.enableForwardAuth !== false) {
        app = app.use(createForwardAuthPlugin(container));
    }

    app = app.get("/", () => "Identity Provider is running. Go to /swagger for API docs.");

    return { app, container };
}
