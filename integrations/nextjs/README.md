# Next.js App Router + React

1. Copy this directory into `app/contact/`. Set `BOLLWARK_SITE_KEY` and `BOLLWARK_SECRET_KEY` in your server environment. Only the public key is passed to the React client.
2. Run `bun run dev` in the Next.js app and open `/contact`. Allow the exact browser origin in the site settings.
3. Solve and submit. The POST handler at `/contact/send` responds **Verified** without delivering a message. Add delivery after the check. Store `result.challengeId` with the submission to find it in Decisions. Failover passes may have no ID. Missing or rejected tokens return 403. An unavailable verifier returns 503.

For a separate React app, put `<Captcha siteKey={publicKey} />` inside the form. Use the same verifier on a server that supports fetch. For AJAX, await `window.Bollwark?.token(form)`, send the opaque `token` on success and call `window.Bollwark?.reset(form)` after each attempt. For self-hosting change both API origins.

[Next.js route handlers](https://nextjs.org/docs/app/getting-started/route-handlers)
