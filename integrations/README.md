# Bollwark integrations

Each folder contains installation instructions and an example for an existing app. The examples target hosted Bollwark. Replace the API origin in both the browser and the server when self-hosting.

| Framework | Entry point |
| --- | --- |
| [WordPress + Contact Form 7](wordpress/) | Plugin for a selected form |
| [Next.js + React](nextjs/) | Contact page and App Router handler |
| [Laravel](laravel/) | Blade template and web routes |
| [Auth.js + Better Auth](auth/) | Credentials sign-in and email signup |
| [Rust + Axum](axum/) | Runnable contact form in the verification crate |

Start in monitor mode on a test site. Keep your site secret on the server. An accepted response with high risk is still a pass while monitoring. The examples stop submission when the proof is missing or verification is unavailable. For a migration, follow [the side-by-side instructions](../INTEGRATION.md#running-alongside-recaptcha).

From the repository root, run `bun test integrations` for the TypeScript checks and `cargo check -p bollwark-verify --features axum --example contact` for the Rust example.
