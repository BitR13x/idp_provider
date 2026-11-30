export type RegistrationMode = "open" | "invite_token" | "disabled";
export type DatabaseType = "sqlite" | "postgres" | "memory";
export type GrantType = "authorization_code" | "refresh_token" | "client_credentials";

export type DeepPartial<T> = {
    [K in keyof T]?: T[K] extends Array<infer U>
        ? Array<U>
        : T[K] extends object
          ? DeepPartial<T[K]>
          : T[K];
};

export interface IdpConfig {
    env: "development" | "production" | "test";
    host: string;
    port: number;
    registrationMode: RegistrationMode;
    registerToken?: string;
    REGISTER_TOKEN: string;
    forwardAuth: {
        allowedHosts: string[];
    };
    database: {
        type: DatabaseType;
        url?: string;
        sqlitePath: string;
        host: string;
        port: number;
        username: string;
        password: string;
        database: string;
        synchronize: boolean;
        logging: boolean;
        DB_HOST: string;
        DB_USER: string;
        DB_PASS: string;
    };
    oidc: {
        issuer: string;
        publicUrl: string;
        cookie: {
            domain?: string;
            secure: boolean;
        };
        jwt: {
            accessTokenTtlSeconds: number;
            idTokenTtlSeconds: number;
            refreshTokenTtlSeconds: number;
            sessionTtlSeconds: number;
            accessTokenExpiration: string;
            idTokenExpiration: string;
            kid: string;
            sessionSecret: string;
        };
        keys: {
            privateKeyPem?: string;
            publicKeyPem?: string;
            privateKeyPath?: string;
            publicKeyPath?: string;
            keyDir: string;
            ephemeral: boolean;
        };
    };
    bootstrap: {
        filePath?: string;
        clientsJson?: string;
        usersJson?: string;
        seedDemoClient: boolean;
        demoClientId: string;
        demoClientSecret: string;
    };
    rateLimit: {
        windowMs: number;
        maxAttempts: number;
    };
    logging: {
        level: string;
    };
    demo: {
        seed: boolean;
        clientId: string;
        clientSecret: string;
    };
}

const DEFAULT_SESSION_SECRET = "dev-session-secret-change-me";
const DEFAULT_REGISTER_TOKEN = "dev-register-token-change-me";

function isPlaceholderSecret(val: string | undefined): boolean {
    if (!val) return true;
    const lower = val.trim().toLowerCase();
    return (
        lower === DEFAULT_SESSION_SECRET ||
        lower === DEFAULT_REGISTER_TOKEN ||
        lower.startsWith("replace-with-") ||
        lower.startsWith("change-me-")
    );
}

function parseBoolean(val: string | undefined, fallback: boolean): boolean {
    if (val === undefined || val === "") return fallback;
    return val.toLowerCase() === "true" || val === "1";
}

function parseList(val: string | undefined): string[] {
    if (!val) return [];
    return val
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
}

function mergeDeep<T extends Record<string, any>>(target: T, source?: DeepPartial<T>): T {
    if (!source) return target;
    const output: Record<string, any> = { ...target };
    for (const key of Object.keys(source)) {
        const val = (source as Record<string, any>)[key];
        if (val === undefined) continue;
        if (
            val !== null &&
            typeof val === "object" &&
            !Array.isArray(val) &&
            typeof output[key] === "object" &&
            output[key] !== null &&
            !Array.isArray(output[key])
        ) {
            output[key] = mergeDeep(output[key], val);
        } else {
            output[key] = val;
        }
    }
    return output as T;
}

export function loadConfig(
    env: Record<string, string | undefined> = process.env,
    overrides?: DeepPartial<IdpConfig>
): IdpConfig {
    const rawEnv = env.NODE_ENV || "development";
    const normalizedEnv: IdpConfig["env"] =
        rawEnv === "production" || rawEnv === "test" ? rawEnv : "development";

    const port = Number(env.PORT ?? 5000);
    const host = env.HOST || "0.0.0.0";
    const publicUrl = env.OIDC_PUBLIC_URL || `http://localhost:${port}`;
    const issuer = env.OIDC_ISSUER || `${publicUrl}/oidc`;

    const databaseUrl = env.DATABASE_URL || undefined;
    let dbType: DatabaseType = "sqlite";
    if (env.DB_TYPE === "postgres" || env.DB_TYPE === "sqlite" || env.DB_TYPE === "memory") {
        dbType = env.DB_TYPE;
    } else if (databaseUrl?.startsWith("postgres")) {
        dbType = "postgres";
    }

    const sessionSecret = env.SESSION_SECRET || DEFAULT_SESSION_SECRET;
    const defaultRegMode: RegistrationMode =
        normalizedEnv === "production" ? "invite_token" : "open";
    const rawRegMode = env.AUTH_REGISTRATION_MODE as RegistrationMode | undefined;
    const registrationMode: RegistrationMode =
        rawRegMode === "open" || rawRegMode === "invite_token" || rawRegMode === "disabled"
            ? rawRegMode
            : defaultRegMode;

    const seedDemoClient = parseBoolean(env.SEED_DEMO_CLIENT, normalizedEnv !== "production");
    const demoClientId = env.DEMO_CLIENT_ID || "demo-client";
    const demoClientSecret = env.DEMO_CLIENT_SECRET || "demo-secret";
    const registerToken = env.REGISTER_TOKEN || undefined;

    const dbHost = env.DB_HOST || "localhost";
    const dbUser = env.DB_USER || "postgres";
    const dbPass = env.DB_PASS || "mysecretpassword";
    const dbName = env.DB_DATABASE || "idp";
    const dbPort = Number(env.DB_PORT ?? 5432);

    const accessTokenTtlSeconds = Number(env.ACCESS_TOKEN_TTL_SECONDS ?? 7200);
    const idTokenTtlSeconds = Number(env.ID_TOKEN_TTL_SECONDS ?? 3600);
    const refreshTokenTtlSeconds = Number(env.REFRESH_TOKEN_TTL_SECONDS ?? 30 * 24 * 3600);
    const sessionTtlSeconds = Number(env.SESSION_TTL_SECONDS ?? 86400);

    const explicitCookieSecure =
        env.SESSION_COOKIE_SECURE !== undefined && env.SESSION_COOKIE_SECURE !== ""
            ? parseBoolean(env.SESSION_COOKIE_SECURE, false)
            : undefined;

    const base: IdpConfig = {
        env: normalizedEnv,
        host,
        port,
        registrationMode,
        registerToken,
        REGISTER_TOKEN: registerToken || DEFAULT_REGISTER_TOKEN,
        forwardAuth: {
            allowedHosts: parseList(env.FORWARD_AUTH_ALLOWED_HOSTS),
        },
        database: {
            type: dbType,
            url: databaseUrl,
            sqlitePath: env.SQLITE_PATH || "idp.sqlite",
            host: dbHost,
            port: dbPort,
            username: dbUser,
            password: dbPass,
            database: dbName,
            synchronize: parseBoolean(env.DB_SYNCHRONIZE, true),
            logging: parseBoolean(env.DB_LOGGING, false),
            DB_HOST: dbHost,
            DB_USER: dbUser,
            DB_PASS: dbPass,
        },
        oidc: {
            issuer,
            publicUrl,
            cookie: {
                domain: env.SESSION_COOKIE_DOMAIN?.trim() || undefined,
                secure:
                    explicitCookieSecure ??
                    (normalizedEnv === "production" && publicUrl.startsWith("https://")),
            },
            jwt: {
                accessTokenTtlSeconds,
                idTokenTtlSeconds,
                refreshTokenTtlSeconds,
                sessionTtlSeconds,
                accessTokenExpiration: `${accessTokenTtlSeconds}s`,
                idTokenExpiration: `${idTokenTtlSeconds}s`,
                kid: env.JWT_KID || "idp-rsa-k1",
                sessionSecret,
            },
            keys: {
                privateKeyPem: env.OIDC_PRIVATE_KEY || undefined,
                publicKeyPem: env.OIDC_PUBLIC_KEY || undefined,
                privateKeyPath: env.OIDC_PRIVATE_KEY_PATH || undefined,
                publicKeyPath: env.OIDC_PUBLIC_KEY_PATH || undefined,
                keyDir: env.OIDC_KEY_DIR || "./data/keys",
                ephemeral: parseBoolean(env.OIDC_KEYS_EPHEMERAL, false),
            },
        },
        bootstrap: {
            filePath: env.OIDC_BOOTSTRAP_FILE || undefined,
            clientsJson: env.OIDC_CLIENTS_JSON || undefined,
            usersJson: env.OIDC_USERS_JSON || undefined,
            seedDemoClient,
            demoClientId,
            demoClientSecret,
        },
        rateLimit: {
            windowMs: Number(env.RATE_LIMIT_WINDOW_MS ?? 60_000),
            maxAttempts: Number(env.RATE_LIMIT_MAX_ATTEMPTS ?? 15),
        },
        logging: {
            level: env.LOG_LEVEL || "info",
        },
        demo: {
            seed: seedDemoClient,
            clientId: demoClientId,
            clientSecret: demoClientSecret,
        },
    };

    const merged = mergeDeep(base, overrides);
    if (
        explicitCookieSecure === undefined &&
        overrides?.oidc?.cookie?.secure === undefined
    ) {
        merged.oidc.cookie.secure =
            merged.env === "production" && merged.oidc.publicUrl.startsWith("https://");
    }

    merged.demo = {
        seed: merged.bootstrap.seedDemoClient,
        clientId: merged.bootstrap.demoClientId,
        clientSecret: merged.bootstrap.demoClientSecret,
    };

    if (merged.env === "production") {
        if (isPlaceholderSecret(merged.oidc.jwt.sessionSecret)) {
            throw new Error("SESSION_SECRET must be set in production");
        }
        if (
            merged.registrationMode === "invite_token" &&
            isPlaceholderSecret(merged.registerToken)
        ) {
            throw new Error(
                "REGISTER_TOKEN must be set in production when AUTH_REGISTRATION_MODE is invite_token"
            );
        }
    }

    return merged;
}

let cachedDefaultConfig: IdpConfig | null = null;

function getDefaultConfig(): IdpConfig {
    if (!cachedDefaultConfig) {
        cachedDefaultConfig = loadConfig();
    }
    return cachedDefaultConfig;
}

// Lazy proxy keeps importing `idp_provider` / `src/config` 100% side-effect-free
export const config: IdpConfig = new Proxy({} as IdpConfig, {
    get(_target, prop, receiver) {
        return Reflect.get(getDefaultConfig(), prop, receiver);
    },
    ownKeys() {
        return Reflect.ownKeys(getDefaultConfig());
    },
    getOwnPropertyDescriptor(_target, prop) {
        return Object.getOwnPropertyDescriptor(getDefaultConfig(), prop);
    },
});
