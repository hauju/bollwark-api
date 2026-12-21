// Server only. No retries because a token can be consumed only once.
type Verification =
    | { status: "accepted"; challengeId?: string }
    | { status: "unavailable" | "rejected" };

export async function verify(token: unknown): Promise<Verification> {
    if (typeof token !== "string" || !token.trim()) return { status: "rejected" };
    const secret = process.env.BOLLWARK_SECRET_KEY;
    if (!secret) return { status: "unavailable" };
    try {
        const response = await fetch("https://api.bollwark.eu/v1/verify", {
            method: "POST",
            headers: { Authorization: `Bearer ${secret}`, "Content-Type": "application/json" },
            body: JSON.stringify({ token }),
            redirect: "error",
            signal: AbortSignal.timeout(5000),
        });
        if (!response.ok) {
            const missing = response.status === 404 && (await response.json())?.error === "Challenge not found";
            return { status: missing || [400, 409, 410, 422].includes(response.status) ? "rejected" : "unavailable" };
        }
        const data = await response.json();
        if (typeof data?.success !== "boolean") return { status: "unavailable" };
        if (!data.success) return { status: "rejected" };
        return typeof data.challenge_id === "string"
            ? { status: "accepted", challengeId: data.challenge_id }
            : { status: "accepted" };
    } catch {
        return { status: "unavailable" };
    }
}
