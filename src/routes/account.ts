import { config } from "../config";
import { TypeOrmIdentityStore } from "../adapters/typeorm/typeorm-store";
import { AccountService } from "../core/account.service";
import { TokenService } from "../core/token.service";
import { AppDataSource } from "../database/ormconfig";
import { createUiPlugin } from "../modules/ui.plugin";
import { getDefaultKeyManager } from "../utils/keys";

const store = new TypeOrmIdentityStore(AppDataSource);
const tokenService = new TokenService(getDefaultKeyManager(), config);
const accountService = new AccountService(store, config);

export const accountRoutes = createUiPlugin({
    config,
    store,
    tokenService,
    accountService,
});
