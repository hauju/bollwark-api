import { verify } from "../verify";

export async function POST(request: Request) {
    const form = await request.formData();
    const message = form.get("message");
    if (typeof message !== "string" || !message.trim()) {
        return new Response("Enter a message.", { status: 400 });
    }
    const result = await verify(form.get("captcha-token"));
    if (result.status === "unavailable") return new Response("Please try again.", { status: 503 });
    if (result.status !== "accepted") return new Response("Please verify again.", { status: 403 });
    // Deliver here and store result.challengeId with the message when present.
    return new Response("Verified");
}
