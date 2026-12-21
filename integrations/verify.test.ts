import { afterEach, expect, mock, test } from "bun:test";
import { POST } from "./nextjs/send/route";
import { protectedAuthorize } from "./auth/authjs";
import { verify } from "./nextjs/verify";

const original = globalThis.fetch;
const secret = process.env.BOLLWARK_SECRET_KEY;
afterEach(() => {
    globalThis.fetch = original;
    if (secret === undefined) delete process.env.BOLLWARK_SECRET_KEY;
    else process.env.BOLLWARK_SECRET_KEY = secret;
});

function mockVerification(body: unknown, status = 200) {
    process.env.BOLLWARK_SECRET_KEY = "server-test";
    const requests: Request[] = [];
    globalThis.fetch = (async (url, init) => {
        requests.push(new Request(url, init));
        return Response.json(body, { status });
    }) as typeof fetch;
    return requests;
}

function submit(token?: string) {
    const body = new URLSearchParams({ message: "Hello" });
    if (token) body.set("captcha-token", token);
    return POST(new Request("https://example.org/contact/send", { method: "POST", body }));
}

test("missing and rejected tokens fail closed", async () => {
    const requests = mockVerification({ success: false });
    expect((await submit()).status).toBe(403);
    expect(requests.length).toBe(0);
    expect((await submit("opaque")).status).toBe(403);
});
test("only the opaque token is forwarded and monitored passes are accepted", async () => {
    const requests = mockVerification({ success: true, risk: "high" });
    expect((await submit("opaque")).status).toBe(200);
    expect(requests.length).toBe(1);
    expect(requests[0].headers.get("Authorization")).toBe("Bearer server-test");
    expect(await requests[0].json()).toEqual({ token: "opaque" });
});
test("outages, unexpected success values and expired challenges", async () => {
    mockVerification({ success: "false" });
    expect((await verify("test")).status).toBe("unavailable");
    mockVerification({ success: true }, 503);
    expect((await submit("test")).status).toBe(503);
    mockVerification({}, 410);
    expect((await submit("test")).status).toBe(403);
});
test("Auth.js delegates only after verification and strips the token", async () => {
    const request = new Request("https://example.org");
    const authorize = protectedAuthorize(async credentials => credentials);
    mockVerification({ success: false });
    expect(await authorize({ captchaToken: "test" }, request)).toBeNull();
    mockVerification({ success: true });
    expect(await authorize({ captchaToken: "test", email: "me@example.org" }, request)).toEqual({ email: "me@example.org" });
});

test("Better Auth only gates email signup and rejects missing proofs", async () => {
    mock.module("better-auth/api", () => ({
        createAuthMiddleware: (fn: Function) => fn,
        APIError: Error,
    }));
    try {
        const { before } = await import("./auth/better-auth");
        const requests = mockVerification({ success: true });
        await before({ path: "/sign-in/email" });
        await expect(before({ path: "/sign-up/email" })).rejects.toThrow("BAD_REQUEST");
        expect(requests.length).toBe(0);
        const headers = new Headers({ "x-bollwark-token": "opaque" });
        await before({ path: "/sign-up/email", headers });
        expect(requests.length).toBe(1);
    } finally {
        mock.restore();
    }
});

test("unknown challenges and missing API endpoints have different outcomes", async () => {
    mockVerification({ error: "Challenge not found" }, 404);
    expect((await submit("test")).status).toBe(403);
    mockVerification({}, 404);
    expect((await submit("test")).status).toBe(503);
});

test("accepted submissions retain the challenge ID when present", async () => {
    mockVerification({ success: true, challenge_id: "abc" });
    expect(await verify("test")).toEqual({ status: "accepted", challengeId: "abc" });
    mockVerification({ success: true, challenge_id: null });
    expect(await verify("test")).toEqual({ status: "accepted" });
});
