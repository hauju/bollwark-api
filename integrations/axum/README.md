# Rust + Axum

The [contact form example](../../crates/bollwark-verify/examples/contact.rs) ships with the verification crate. From the repository root, set `BOLLWARK_SITE_KEY` and `BOLLWARK_SECRET_KEY` in the server environment and allow `http://127.0.0.1:3100` on your test site.

```sh
cargo run -p bollwark-verify --features axum --example contact
```

Open `http://127.0.0.1:3100`, solve the challenge and submit. Check for HTTP 200 on success. A stale token returns 409 and a verifier outage returns 503. The handler intentionally sends no mail. Insert your delivery logic in the passed branch.

For a JSON endpoint see the [existing Captcha extractor](../../crates/bollwark-verify/src/axum.rs). For self-hosting change the API origin in `contact.rs`.
