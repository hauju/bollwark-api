# Auth.js and Better Auth

Copy the desired server module plus [verify.ts](../nextjs/verify.ts) and [Captcha.tsx](../nextjs/Captcha.tsx). Keep the relative directories or adjust the import. Set `BOLLWARK_SECRET_KEY` on the server. Render `<Captcha siteKey={publicKey} />` inside your form. Never send the site secret to the client.

## Auth.js Credentials

Add `captchaToken: {}` alongside email and password in the provider's `credentials`. Set `authorize: protectedAuthorize(existingAuthorize)` using the export from `authjs.ts`. Your existing callback must still validate credentials. This covers [Credentials sign-in](https://authjs.dev/getting-started/authentication/credentials). A separate registration endpoint must also verify a fresh token before creating an account.

```ts
// In the submit handler after preventDefault()
const result = await window.Bollwark?.token(form);
if (!result?.ok) throw new Error("Complete the CAPTCHA");
try {
    await signIn("credentials", { email, password, captchaToken: result.token });
} finally {
    window.Bollwark?.reset(form);
}
```

## Better Auth email signup

Import `before` from `better-auth.ts` and register it in `betterAuth({ …, hooks: { before } })`. Merge the check into any [existing before hook](https://www.better-auth.com/docs/concepts/hooks). The hook only runs on `/sign-up/email`.

```ts
const result = await window.Bollwark?.token(form);
if (!result?.ok) throw new Error("Complete the CAPTCHA");
try {
    await authClient.signUp.email({
        name, email, password,
        fetchOptions: { headers: { "x-bollwark-token": result.token } },
    });
} finally {
    window.Bollwark?.reset(form);
}
```

Test that a request without a token never reaches the account operation. On a valid solve normal authentication rules still apply. Keep token headers and form bodies out of logs.
