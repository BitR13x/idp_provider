import { config } from "../config";
import { TypeOrmIdentityStore } from "../adapters/typeorm/typeorm-store";
import { OidcService } from "../core/oidc.service";
import { TokenService } from "../core/token.service";
import { AppDataSource } from "../database/ormconfig";
import { createOidcPlugin } from "../modules/oidc.plugin";
import { getDefaultKeyManager } from "../utils/keys";

const store = new TypeOrmIdentityStore(AppDataSource);
const keyManager = getDefaultKeyManager();
const tokenService = new TokenService(keyManager, config);
const oidcService = new OidcService(store, tokenService, keyManager, config);

export const oidcRoutes = createOidcPlugin({
    config,
    store,
    keyManager,
    tokenService,
    oidcService,
});
