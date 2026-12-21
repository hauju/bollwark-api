import { APIError, createAuthMiddleware } from "better-auth/api";
import { verify } from "../nextjs/verify";

export const before = createAuthMiddleware(async ctx => {
    if (ctx.path !== "/sign-up/email") return;
    const result = await verify(ctx.headers?.get("x-bollwark-token"));
    if (result.status === "unavailable") {
        throw new APIError("SERVICE_UNAVAILABLE", { message: "Please try again." });
    }
    if (result.status !== "accepted") {
        throw new APIError("BAD_REQUEST", { message: "Complete the CAPTCHA again." });
    }
});
