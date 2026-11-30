export class SlidingWindowRateLimiter {
    private readonly hits = new Map<string, number[]>();

    constructor(
        private readonly windowMs: number,
        private readonly maxAttempts: number
    ) {}

    public consume(key: string, now: number = Date.now()): {
        allowed: boolean;
        retryAfterSeconds: number;
    } {
        if (this.maxAttempts <= 0) {
            return { allowed: true, retryAfterSeconds: 0 };
        }

        const cutoff = now - this.windowMs;
        const recent = (this.hits.get(key) || []).filter((ts) => ts > cutoff);

        if (recent.length >= this.maxAttempts) {
            this.hits.set(key, recent);
            const oldest = recent[0] ?? now;
            const retryAfterMs = Math.max(1000, oldest + this.windowMs - now);
            return {
                allowed: false,
                retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
            };
        }

        recent.push(now);
        this.hits.set(key, recent);
        return { allowed: true, retryAfterSeconds: 0 };
    }
}

export function extractClientKey(request: Request): string {
    const xff = request.headers.get("x-forwarded-for");
    if (xff) {
        const first = xff.split(",")[0]?.trim();
        if (first) return first;
    }
    const realIp = request.headers.get("x-real-ip")?.trim();
    if (realIp) return realIp;
    return "local";
}
