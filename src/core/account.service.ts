import type { IdpConfig } from "../config";
import { constantTimeEqual, hashSecret, verifySecretTimingSafe } from "./crypto";
import type { IdentityStore, UserRecord } from "./ports";

export type AccountErrorCode =
    | "REGISTRATION_DISABLED"
    | "INVALID_INVITE_TOKEN"
    | "WEAK_PASSWORD"
    | "INVALID_EMAIL"
    | "USER_EXISTS"
    | "INVALID_CREDENTIALS";

export class AccountError extends Error {
    constructor(
        public readonly code: AccountErrorCode,
        message: string,
        public readonly status: number
    ) {
        super(message);
        this.name = "AccountError";
    }
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function tryGetOrigin(rawUrl: string): string | null {
    try {
        return new URL(rawUrl).origin;
    } catch {
        return null;
    }
}

function matchesAllowedHost(host: string, allowedHosts: string[]): boolean {
    const normalizedHost = host.toLowerCase();
    for (const rawPattern of allowedHosts) {
        const pattern = rawPattern.trim().toLowerCase();
        if (!pattern) continue;
        if (pattern.startsWith("*.")) {
            const dotSuffix = pattern.slice(1); // ".corp.local"
            if (
                normalizedHost.endsWith(dotSuffix) &&
                normalizedHost.length > dotSuffix.length
            ) {
                return true;
            }
        } else if (normalizedHost === pattern) {
            return true;
        }
    }
    return false;
}

export class AccountService {
    constructor(
        private readonly store: IdentityStore,
        private readonly config: IdpConfig
    ) {}

    public async registerUser(input: {
        username: string;
        email: string;
        password: string;
        inviteToken?: string;
    }): Promise<UserRecord> {
        if (this.config.registrationMode === "disabled") {
            throw new AccountError("REGISTRATION_DISABLED", "Registration is disabled", 403);
        }

        if (this.config.registrationMode === "invite_token") {
            const expected = this.config.registerToken;
            if (!expected || !input.inviteToken || !constantTimeEqual(input.inviteToken, expected)) {
                throw new AccountError(
                    "INVALID_INVITE_TOKEN",
                    "A valid invite token is required to register",
                    403
                );
            }
        }

        const username = input.username.trim();
        const email = input.email.trim().toLowerCase();

        if (!username) {
            throw new AccountError("INVALID_CREDENTIALS", "Username is required", 400);
        }
        if (!EMAIL_PATTERN.test(email)) {
            throw new AccountError("INVALID_EMAIL", "A valid email address is required", 400);
        }
        if (input.password.length < 8) {
            throw new AccountError(
                "WEAK_PASSWORD",
                "Password must be at least 8 characters long",
                400
            );
        }

        const [byUsername, byEmail] = await Promise.all([
            this.store.users.findByUsername(username),
            this.store.users.findByEmail(email),
        ]);
        if (byUsername || byEmail) {
            throw new AccountError("USER_EXISTS", "User already exists", 409);
        }

        const passwordHash = await hashSecret(input.password);
        try {
            return await this.store.users.create({
                username,
                email,
                passwordHash,
            });
        } catch {
            throw new AccountError("USER_EXISTS", "User already exists", 409);
        }
    }

    public async authenticateUser(username: string, password: string): Promise<UserRecord | null> {
        const trimmed = username.trim();
        const user = trimmed ? await this.store.users.findByUsername(trimmed) : null;
        const ok = await verifySecretTimingSafe(user?.passwordHash, password);
        return ok && user ? user : null;
    }

    public async validateReturnTo(
        returnTo: string | undefined,
        requestOrigin?: string
    ): Promise<string> {
        if (!returnTo || /[\x00-\x1f\x7f]/.test(returnTo)) {
            return "/";
        }

        if (returnTo.startsWith("/")) {
            if (returnTo.startsWith("//") || returnTo.startsWith("/\\")) {
                return "/";
            }
            return returnTo;
        }

        let parsed: URL;
        try {
            parsed = new URL(returnTo);
        } catch {
            return "/";
        }

        if (
            (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
            parsed.username ||
            parsed.password
        ) {
            return "/";
        }

        const publicOrigin = tryGetOrigin(this.config.oidc.publicUrl);
        if (
            (parsed.origin === publicOrigin || (requestOrigin && parsed.origin === requestOrigin)) &&
            parsed.pathname === "/oidc/authorize"
        ) {
            return `${parsed.pathname}${parsed.search}`;
        }

        if (matchesAllowedHost(parsed.host, this.config.forwardAuth.allowedHosts)) {
            return parsed.toString();
        }

        const clients = await this.store.clients.listAll();
        for (const client of clients) {
            if (client.redirectUris.includes(returnTo)) {
                return returnTo;
            }
        }

        return "/";
    }
}
