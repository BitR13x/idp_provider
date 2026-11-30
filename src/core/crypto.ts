import argon2 from "argon2";
import { createHash, timingSafeEqual } from "node:crypto";

let dummyHashPromise: Promise<string> | null = null;

function getDummyHash(): Promise<string> {
    if (!dummyHashPromise) {
        dummyHashPromise = argon2.hash("idp-timing-mitigation-placeholder-secret");
    }
    return dummyHashPromise;
}

export async function hashSecret(plain: string): Promise<string> {
    return argon2.hash(plain);
}

export async function verifySecret(hash: string, plain: string): Promise<boolean> {
    try {
        return await argon2.verify(hash, plain);
    } catch {
        return false;
    }
}

export async function verifySecretTimingSafe(
    hash: string | undefined,
    plain: string
): Promise<boolean> {
    if (!hash) {
        const dummy = await getDummyHash();
        await verifySecret(dummy, plain);
        return false;
    }
    return verifySecret(hash, plain);
}

export function constantTimeEqual(a: string, b: string): boolean {
    const digestA = createHash("sha256").update(a, "utf8").digest();
    const digestB = createHash("sha256").update(b, "utf8").digest();
    const digestsMatch = timingSafeEqual(digestA, digestB);
    return digestsMatch && Buffer.byteLength(a, "utf8") === Buffer.byteLength(b, "utf8");
}

export function computePkceS256Challenge(verifier: string): string {
    return createHash("sha256").update(verifier, "ascii").digest("base64url");
}

export function verifyPkceS256(verifier: string, expectedChallenge: string): boolean {
    return constantTimeEqual(computePkceS256Challenge(verifier), expectedChallenge);
}
