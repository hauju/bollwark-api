import { verify } from "../nextjs/verify";

// Wrap the existing Credentials provider's authorize callback.
export function protectedAuthorize<T>(
    authorize: (credentials: Partial<Record<string, unknown>>, request: Request) => Promise<T>,
) {
    return async (credentials: Partial<Record<string, unknown>>, request: Request) => {
        const { captchaToken, ...login } = credentials;
        const result = await verify(captchaToken);
        if (result.status === "unavailable") throw new Error("Verification unavailable");
        if (result.status !== "accepted") return null;
        return authorize(login, request);
    };
}
