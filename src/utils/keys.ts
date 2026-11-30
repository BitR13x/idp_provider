import * as jose from "jose";
import { config } from "../config";
import { KeyManager, type SigningKeyLike } from "../core/keys";

let defaultManager = new KeyManager({
    ...config.oidc.keys,
    kid: config.oidc.jwt.kid,
});

export const initializeKeys = async (): Promise<void> => {
    defaultManager = new KeyManager({
        ...config.oidc.keys,
        kid: config.oidc.jwt.kid,
    });
    await defaultManager.initialize();
};

export const getPrivateKey = (): SigningKeyLike => {
    return defaultManager.getSigningKey().privateKey;
};

export const getJWKS = (): { keys: jose.JWK[] } => {
    return defaultManager.getJWKS();
};
