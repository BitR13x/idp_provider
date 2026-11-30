import { Elysia } from "elysia";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { IdpConfig } from "../config";
import { AccountError, type AccountService } from "../core/account.service";
import type { IdentityStore } from "../core/ports";
import type { TokenService } from "../core/token.service";
import { SlidingWindowRateLimiter, extractClientKey } from "./rate-limit";
import { clearSessionCookie, resolveSessionFromCookie, setSessionCookie } from "./session.plugin";

export interface UiPluginDependencies {
    config: IdpConfig;
    store: IdentityStore;
    tokenService: TokenService;
    accountService: AccountService;
}

const PUBLIC_DIR = join(import.meta.dir, "../../public");

function servePublicFile(filename: string, contentType: string): Response {
    const content = readFileSync(join(PUBLIC_DIR, filename));
    return new Response(content, {
        status: 200,
        headers: {
            "Content-Type": contentType,
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
        },
    });
}

function isCrossOriginSubmission(request: Request, publicUrl: string): boolean {
    const origin = request.headers.get("origin");
    if (!origin) return false;

    const reqOrigin = (() => {
        try {
            return new URL(request.url).origin;
        } catch {
            return null;
        }
    })();

    const pubOrigin = (() => {
        try {
            return new URL(publicUrl).origin;
        } catch {
            return null;
        }
    })();

    return origin !== reqOrigin && origin !== pubOrigin;
}

function isJsonRequest(request: Request): boolean {
    const ct = request.headers.get("content-type") || "";
    return ct.toLowerCase().includes("application/json");
}

function coerceRecord(body: unknown): Record<string, string> {
    if (!body) return {};
    if (typeof body === "string") {
        const trimmed = body.trim();
        if (trimmed.startsWith("{")) {
            try {
                return coerceRecord(JSON.parse(trimmed));
            } catch {
                return {};
            }
        }
        const out: Record<string, string> = {};
        for (const [k, v] of new URLSearchParams(body).entries()) {
            out[k] = v;
        }
        return out;
    }
    if (typeof body === "object") {
        const out: Record<string, string> = {};
        for (const [k, v] of Object.entries(body as Record<string, unknown>)) {
            if (typeof v === "string") out[k] = v;
            else if (v !== undefined && v !== null) out[k] = String(v);
        }
        return out;
    }
    return {};
}

export function createUiPlugin(deps: UiPluginDependencies) {
    const rateLimiter = new SlidingWindowRateLimiter(
        deps.config.rateLimit.windowMs,
        deps.config.rateLimit.maxAttempts
    );

    return new Elysia()
        .get("/auth.css", () => servePublicFile("auth.css", "text/css; charset=utf-8"))
        .get("/login.html", () => servePublicFile("login.html", "text/html; charset=utf-8"))
        .get("/register.html", () => servePublicFile("register.html", "text/html; charset=utf-8"))

        .get("/login", async ({ query, cookie, redirect, request }) => {
            const user = await resolveSessionFromCookie(cookie, deps);
            if (user) {
                const reqOrigin = new URL(request.url).origin;
                const safeTarget = await deps.accountService.validateReturnTo(
                    typeof query?.return_to === "string" ? query.return_to : undefined,
                    reqOrigin
                );
                return redirect(safeTarget);
            }
            return servePublicFile("login.html", "text/html; charset=utf-8");
        })

        .post("/login", async ({ body, query, cookie, redirect, request, status, set }) => {
            if (isCrossOriginSubmission(request, deps.config.oidc.publicUrl)) {
                return status(403, { error: "csrf_blocked", message: "Cross-origin POST rejected" });
            }

            const rl = rateLimiter.consume(`login:${extractClientKey(request)}`);
            if (!rl.allowed) {
                set.headers["Retry-After"] = String(rl.retryAfterSeconds);
                return status(429, {
                    error: "too_many_requests",
                    message: "Too many login attempts. Please try again later.",
                });
            }

            const fields = coerceRecord(body);
            const username = fields.username || "";
            const password = fields.password || "";
            const returnTo =
                typeof query?.return_to === "string" ? query.return_to : fields.return_to || "";

            const user = await deps.accountService.authenticateUser(username, password);
            if (!user) {
                if (isJsonRequest(request)) {
                    return status(401, {
                        error: "INVALID_CREDENTIALS",
                        message: "Incorrect username or password",
                    });
                }
                const errorMsg = encodeURIComponent("Incorrect username or password");
                return redirect(
                    `/login?error=${errorMsg}&return_to=${encodeURIComponent(returnTo)}`
                );
            }

            const sessionToken = await deps.tokenService.issueSessionToken(user);
            setSessionCookie(cookie, sessionToken, deps.config);

            const reqOrigin = new URL(request.url).origin;
            const safeTarget = await deps.accountService.validateReturnTo(returnTo, reqOrigin);
            return redirect(safeTarget);
        })

        .post("/logout", async ({ cookie, redirect, request, query, status }) => {
            if (isCrossOriginSubmission(request, deps.config.oidc.publicUrl)) {
                return status(403, { error: "csrf_blocked", message: "Cross-origin POST rejected" });
            }
            clearSessionCookie(cookie, deps.config);
            const reqOrigin = new URL(request.url).origin;
            const returnTo = typeof query?.return_to === "string" ? query.return_to : undefined;
            const safeTarget = returnTo
                ? await deps.accountService.validateReturnTo(returnTo, reqOrigin)
                : "/login";
            return redirect(safeTarget);
        })

        .get("/register", async ({ cookie, query, redirect, request, status }) => {
            if (deps.config.registrationMode === "disabled") {
                return status(403, "Registration is disabled");
            }
            const user = await resolveSessionFromCookie(cookie, deps);
            if (user) {
                const reqOrigin = new URL(request.url).origin;
                const safeTarget = await deps.accountService.validateReturnTo(
                    typeof query?.return_to === "string" ? query.return_to : undefined,
                    reqOrigin
                );
                return redirect(safeTarget);
            }
            return servePublicFile("register.html", "text/html; charset=utf-8");
        })

        .post("/register", async ({ body, query, cookie, redirect, request, status, set }) => {
            if (isCrossOriginSubmission(request, deps.config.oidc.publicUrl)) {
                return status(403, { error: "csrf_blocked", message: "Cross-origin POST rejected" });
            }

            const rl = rateLimiter.consume(`register:${extractClientKey(request)}`);
            if (!rl.allowed) {
                set.headers["Retry-After"] = String(rl.retryAfterSeconds);
                return status(429, {
                    error: "too_many_requests",
                    message: "Too many registration attempts. Please try again later.",
                });
            }

            const fields = coerceRecord(body);
            const returnTo =
                typeof query?.return_to === "string" ? query.return_to : fields.return_to || "";
            const inviteToken =
                fields.invite_token ||
                fields.register_token ||
                (typeof query?.invite_token === "string" ? query.invite_token : undefined);

            try {
                const newUser = await deps.accountService.registerUser({
                    username: fields.username || "",
                    email: fields.email || "",
                    password: fields.password || "",
                    inviteToken,
                });

                const sessionToken = await deps.tokenService.issueSessionToken(newUser);
                setSessionCookie(cookie, sessionToken, deps.config);

                const reqOrigin = new URL(request.url).origin;
                const safeTarget = await deps.accountService.validateReturnTo(returnTo, reqOrigin);
                return redirect(safeTarget);
            } catch (err) {
                if (isJsonRequest(request)) {
                    if (err instanceof AccountError) {
                        return status(err.status as any, {
                            error: err.code,
                            message: err.message,
                        });
                    }
                    return status(500, {
                        error: "REGISTRATION_FAILED",
                        message: "Failed to create user",
                    });
                }

                const message =
                    err instanceof AccountError ? err.message : "Failed to create user";
                return redirect(
                    `/register?error=${encodeURIComponent(message)}&return_to=${encodeURIComponent(
                        returnTo
                    )}`
                );
            }
        });
}
