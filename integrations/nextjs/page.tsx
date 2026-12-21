import { Captcha } from "./Captcha";

export const dynamic = "force-dynamic";

export default function Contact() {
    const siteKey = process.env.BOLLWARK_SITE_KEY;
    if (!siteKey) throw new Error("Missing BOLLWARK_SITE_KEY");
    return (
        <form action="/contact/send" method="post">
            <label>Message <textarea name="message" required /></label>
            <Captcha siteKey={siteKey} />
            <button type="submit">Send</button>
        </form>
    );
}
