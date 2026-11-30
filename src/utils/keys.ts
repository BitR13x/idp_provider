import * as jose from "jose";
import { config } from "../config";
import { KeyManager, type SigningKeyLike } from "../core/keys";

const defaultManager = new KeyManager({
    ...config.oidc.keys,
    kid: config.oidc.jwt.kid,
});

export const getDefaultKeyManager = (): KeyManager => defaultManager;

export const initializeKeys = async (options?: { ephemeral?: boolean }): Promise<void> => {
    if (options?.ephemeral) {
        const ephemeralManager = new KeyManager({
            ...config.oidc.keys,
            ephemeral: true,
            kid: config.oidc.jwt.kid,
        });
        await ephemeralManager.initialize();
        Object.assign(defaultManager, ephemeralManager);
        return;
    }
    await defaultManager.initialize();
};

export const getPrivateKey = (): SigningKeyLike => {
    return defaultManager.getSigningKey().privateKey;
};

export const getJWKS = (): { keys: jose.JWK[] } => {
    return defaultManager.getJWKS();
};
