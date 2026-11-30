import * as jose from "jose";
import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { IdpConfig } from "../config";

export type SigningKeyLike = CryptoKey | jose.KeyObject;

export type KeyManagerOptions = IdpConfig["oidc"]["keys"] & {
    kid: string;
};

export class KeyManager {
    private privateKey: SigningKeyLike | null = null;
    private publicKey: SigningKeyLike | null = null;
    private jwks: { keys: jose.JWK[] } = { keys: [] };

    constructor(private readonly options: KeyManagerOptions) {}

    public isInitialized(): boolean {
        return this.privateKey !== null && this.publicKey !== null;
    }

    public async initialize(): Promise<void> {
        const { pkcs8Pem, spkiPem } = this.resolvePemPair();

        this.privateKey = await jose.importPKCS8(pkcs8Pem, "RS256");
        this.publicKey = await jose.importSPKI(spkiPem, "RS256");

        const jwk = await jose.exportJWK(this.publicKey);
        jwk.kid = this.options.kid;
        jwk.use = "sig";
        jwk.alg = "RS256";

        this.jwks = { keys: [jwk] };
    }

    public getSigningKey(): { privateKey: SigningKeyLike; kid: string; alg: "RS256" } {
        if (!this.privateKey) {
            throw new Error("KeyManager has not been initialized");
        }
        return {
            privateKey: this.privateKey,
            kid: this.options.kid,
            alg: "RS256",
        };
    }

    public async getVerificationKey(kid?: string): Promise<SigningKeyLike> {
        if (!this.publicKey) {
            throw new Error("KeyManager has not been initialized");
        }
        if (kid) {
            const match = this.jwks.keys.find((k) => k.kid === kid);
            if (!match) {
                throw new Error(`Unknown key id: ${kid}`);
            }
            return (await jose.importJWK(match, "RS256")) as SigningKeyLike;
        }
        return this.publicKey;
    }

    public getJWKS(): { keys: jose.JWK[] } {
        if (!this.isInitialized()) {
            throw new Error("KeyManager has not been initialized");
        }
        return { keys: this.jwks.keys.map((k) => ({ ...k })) };
    }

    private resolvePemPair(): { pkcs8Pem: string; spkiPem: string } {
        // 1. Explicit PEM strings in config/env
        if (this.options.privateKeyPem) {
            return this.normalizePemStrings(
                this.options.privateKeyPem.replace(/\\n/g, "\n"),
                this.options.publicKeyPem?.replace(/\\n/g, "\n")
            );
        }

        // 2. Explicit file paths in config/env
        if (this.options.privateKeyPath) {
            const priv = readFileSync(this.options.privateKeyPath, "utf8");
            const pub =
                this.options.publicKeyPath && existsSync(this.options.publicKeyPath)
                    ? readFileSync(this.options.publicKeyPath, "utf8")
                    : undefined;
            return this.normalizePemStrings(priv, pub);
        }

        // 3. Ephemeral in-memory generation
        if (this.options.ephemeral) {
            return this.generateFreshPair();
        }

        // 4. Legacy src/config/private.pem fallback if already present on disk
        const legacyPrivPath = join(import.meta.dir, "../config/private.pem");
        const legacyPubPath = join(import.meta.dir, "../config/public.pem");
        const keyDirPrivPath = join(this.options.keyDir, "private.pem");
        const keyDirPubPath = join(this.options.keyDir, "public.pem");

        if (!existsSync(keyDirPrivPath) && existsSync(legacyPrivPath)) {
            const priv = readFileSync(legacyPrivPath, "utf8");
            const pub = existsSync(legacyPubPath)
                ? readFileSync(legacyPubPath, "utf8")
                : undefined;
            return this.normalizePemStrings(priv, pub);
        }

        // 5. Key directory read or auto-generate & persist
        if (existsSync(keyDirPrivPath)) {
            const priv = readFileSync(keyDirPrivPath, "utf8");
            const pub = existsSync(keyDirPubPath)
                ? readFileSync(keyDirPubPath, "utf8")
                : undefined;
            return this.normalizePemStrings(priv, pub);
        }

        const generated = this.generateFreshPair();
        mkdirSync(this.options.keyDir, { recursive: true });
        writeFileSync(keyDirPrivPath, generated.pkcs8Pem, { encoding: "utf8", mode: 0o600 });
        writeFileSync(keyDirPubPath, generated.spkiPem, { encoding: "utf8", mode: 0o644 });
        return generated;
    }

    private normalizePemStrings(
        rawPrivatePem: string,
        rawPublicPem?: string
    ): { pkcs8Pem: string; spkiPem: string } {
        const privKeyObj = createPrivateKey(rawPrivatePem);
        const pubKeyObj = rawPublicPem ? createPublicKey(rawPublicPem) : createPublicKey(privKeyObj);
        return {
            pkcs8Pem: privKeyObj.export({ type: "pkcs8", format: "pem" }).toString(),
            spkiPem: pubKeyObj.export({ type: "spki", format: "pem" }).toString(),
        };
    }

    private generateFreshPair(): { pkcs8Pem: string; spkiPem: string } {
        const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
        return {
            pkcs8Pem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
            spkiPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
        };
    }
}
