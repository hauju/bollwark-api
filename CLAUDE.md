# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & Test Commands

```bash
cargo build                              # Build
cargo run                                # Run server (listens on 0.0.0.0:3000)
cargo test                               # Run all tests (unit + integration)
cargo test --lib                         # Unit tests only
cargo test --test api_integration        # Integration tests only
cargo test puzzle::challenge::tests      # Single test module
cargo test test_full_flow                # Single test by name
cargo clippy -- -D warnings              # Lint (warnings → errors)
cargo fmt                                # Format
```

A `justfile` wraps these (`just build`, `just test`, `just lint`, `just ci`). `just ci` runs `fmt-check + lint + test`.

## Configuration

All runtime config is via environment variables; every setting has a default. **`CONFIGURATION.md` is
the source of truth.** The most load-bearing knobs, and why they exist, are in
`.claude/rules/configuration.md`.

## Architecture

Self-hostable proof-of-work CAPTCHA service. Clients solve a PoW puzzle (find a nonce whose hash — Argon2id by default, SHA-256 optionally — has N leading zero bits) to prove they are not bots. Rust edition 2024.

Two scoring passes bracket every successful solve:

1. **Puzzle-time** (`GET /v1/puzzle`): score the request, pick an `EscalationTier`, then either issue a PoW puzzle at a tier-adjusted difficulty, or short-circuit with `429` for the `Block` tier.
2. **Verify-time** (`POST /v1/verify`): after the PoW check passes, run a second scoring pass on signals only available at submit (time-on-page — derived server-side as `now - challenge.created_at`, not client-reported — honeypot, behavioural telemetry). Decision is `Pass` / `ShadowFail` (return `success: true` but emit a WARN log) / `Block` (return `success: false`). The decision is also returned as `risk: low|elevated|high` (`api::types::RiskBand`) so an integrator can step up on a shadow-failed submission; `success` stays the enforcement, which is why a monitored site answers `success: true` next to `risk: high`, and an invalid proof of work carries no band at all.

### Module Layout

- **`puzzle/`** — Challenges, proof-of-work generation and verification.
- **`risk/`** — Scoring + escalation. Each signal lives in its own module so it can be disabled by config:
- **`dashboard/`** — SQLite decision log, admin endpoints and analytics queries.
- **`storage/`** — `Store` trait and its in-memory implementation, with optional SQLite persistence for sites.
- **`api/`** — Axum router. `handlers.rs` orchestrates both scoring passes; `assets.rs` serves the versioned widget bundle.
- **`site/`** — Site registration and the per-site `SitePolicy` overlay.
- **`failover/`** — Accepts widget claims made while the service was unreachable. Off by default.
- **`error.rs`** — `CaptchaError` enum implementing `IntoResponse` for Axum error mapping.
- **`config.rs`** — `AppConfig` loaded from environment variables with defaults.
- **`static/`** — The browser widget, its worker and the operator pages. No build step.

### Rules per subsystem

The rules for each subsystem, and why they exist, live in `.claude/rules/`. Claude Code loads a file
when it reads code the file covers. If yours does not, or you are planning a change before opening
the code, read the file first.

| Working on | Read |
|---|---|
| Any environment variable or default | `configuration.md` |
| Challenges, proof of work, dwell time | `puzzle.md` |
| Signals, weights, tiers, load ladder, client IP | `risk-scoring.md` |
| Behaviour blob, honeypot, verify decision | `verify-scoring.md` |
| Decision log, admin queries, GeoIP | `dashboard.md` |
| `Store` trait, rate counters, site persistence | `storage.md` |
| Handlers, extractors, CORS, endpoint list | `api.md` |
| `SitePolicy`, monitor mode, origins | `sites.md` |
| Browser widget, worker, asset bundle, accessibility, translations | `widget.md` |
| Outage windows, failover claims | `failover.md` |
| Shutdown, public endpoint monitor, log backpressure | `operations.md` |
| Load generator, Argon2 cost, Playwright | `harnesses.md` |

When a change alters one of these rules, update its file in the same commit. Keep this file for what
every task needs.

### Never break these

- **Cookie-free.** Never set or read a cookie, and add no client-side storage or fingerprinting.
- **Emit only the truncated client IP** (`risk::anonymize_ip`), in the decision log and in tracing. Only live scoring sees the full one.
- **Never trust the client's own timing.** Time on page comes from `challenge.dwell_since`.
- **Handlers read thresholds from the resolved `SitePolicy`**, never from `state.config`.
- **Forwarded headers count only when the immediate peer is in `TRUSTED_PROXIES`.**
- **Changes must work with widgets already deployed on customer sites.** Fields missing from an older widget score 0.
- **Never describe training samples as anonymous.** They are pseudonymous.

### Key Design Decisions

- `Store` trait uses `impl Future` return types (RPITIT) instead of `async_trait` — requires Rust 1.75+.
- `AppState.store` is typed as `Arc<InMemoryStore>` (concrete), not `Arc<dyn Store>`. This will need to change when adding alternative backends.
- Challenges are deleted after successful PoW verification (single-use). Failed PoW leaves the challenge intact for retry, but `VERIFY_MAX_ATTEMPTS` (default 10) bounds retries: the store evicts a challenge once its failed-attempt counter hits the cap, so one challenge can't be used as an unlimited work amplifier. A verify-time `Block` decision still consumes the challenge — the PoW already succeeded.
- PoW verification runs inline for SHA-256 (a single hash) but is offloaded to `spawn_blocking` for Argon2id, since a memory-hard hash on an async worker thread would let a flood of `/v1/verify` attempts starve the runtime and stall every endpoint. Dispatch is on `challenge.algorithm` in the verify handler.
- `MAX_ACTIVE_CHALLENGES` (default 1,000,000; `0` disables) is a global memory backstop: when the challenge map hits the ceiling, the puzzle handler sheds new issuance via the `Block`/429 path regardless of per-request score. Distinct from `IP_HARD_LIMIT` (per-IP) — it bounds a distributed or IPv6 /64-spread flood that stays under the per-IP cap.
- `CLEANUP_INTERVAL_SECS` is coerced to ≥ 1s at config load: `tokio::time::interval` panics on a zero period, and that panic (swallowed inside the spawned task) would silently disable the only reclaimer for the challenge and rate-window maps.
- `ShadowFail` has no persistent quarantine store; the structured WARN log is the audit trail, and `risk: "elevated"` on the verify response is the integrator-facing signal.
- The TLS fingerprint signal deliberately doesn't do native TLS inspection — it reads a header set by a trusted reverse proxy (e.g. Cloudflare's `cf-ja4`). The `TRUSTED_PROXIES` CIDR check is what prevents direct clients from spoofing the header.
- Each signal self-gates on its own input: header anomaly always computes; IP reputation is 0 without `IP_REPUTATION_FILE`; TLS fingerprint is 0 unless a trusted proxy supplies the header. There is no global scoring toggle — the service is cookie-free and scores under legitimate interest with data minimization.
- Integration tests use `tower::ServiceExt::oneshot` with a manually-injected `ConnectInfo` extension to simulate client connections without binding a real port.
- Difficulty 8 is used in tests (instead of the production default 18) to keep solve times fast.
