---
paths:
  - "src/api/**"
  - "src/dashboard/routes.rs"
  - "tests/api_integration.rs"
---

# HTTP API

- **`api/`** — Axum router. `handlers.rs` contains the three handlers and is where the puzzle-time + verify-time scoring is orchestrated. The puzzle handler uses `risk::client_ip` to resolve the real client behind a trusted reverse proxy (XFF walked rightmost-untrusted) before scoring per-IP signals. `state.rs` defines `AppState` (shared via `Arc`) and `info_urls_from_config`; the threshold structs are no longer built there — both handlers derive them per request from the site's `SitePolicy` (see `sites.md`). `extract.rs` holds the `AppJson`/`AppQuery` wrappers (rejections rendered through the app's JSON error envelope) and `bearer_token`, the single `Authorization` parser — RFC 7235 makes the scheme case-insensitive, and one helper is what keeps that true at all three call sites (`/v1/verify`, `POST /v1/sites`, the dashboard router). The CORS layer is scoped: only `GET /v1/puzzle` and the widget assets are CORS-enabled, always wildcard — the per-site `allowed_origins` check in `get_puzzle` is the origin control, and open CORS is what lets the widget read its 403; `/v1/verify`, `/v1/sites`, and `/v1/admin/*` have no CORS layer (browsers can't reach them cross-origin).

## API endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /v1/puzzle?site_key=<uuid>[&refresh_of=<uuid>]` | None | Score request and issue a PoW puzzle (with `algorithm`/`prefix`/`difficulty`) for any non-block tier, or `429` for `Block`. Cookie-free — never sets a cookie. |
| `POST /v1/verify` | Bearer (site secret) | Verify a solution server-to-server. Body is either the widget's opaque `token` (hex-encoded JSON, unpacked by `VerifyRequest::resolve`) or explicit fields: `challenge_id` plus `nonce`, optional `honeypot`, `behavior`. Optional top-level `remote_ip` (the visitor's address as the integrator saw it) is compared with `challenge.issued_to`; the response carries `risk: low|elevated|high` next to `success`, plus `signals` (names of the non-zero breakdown fields via `VerifyBreakdown::fired_signals`, omitted when empty, never weights). Time-on-page is derived server-side from `challenge.dwell_since`, never trusted from the client. `resolve()` returns a `ResolvedVerify::{Solved,Failover}` enum — the failover arm forks before any challenge lookup (see `failover.md`) and answers `{success, failover: true}`. |
| `POST /v1/sites` | Bearer (`ADMIN_TOKEN`) | Register a site, returns site_key + secret + echoed `allowed_origins` + `policy`. Optional `allowed_origins` (`http(s)://host[:port]`, max 32) restricts which browser origins `GET /v1/puzzle` serves; optional `policy` overrides this site's scoring thresholds (validated post-merge, 400 on a set that would disable protection). Returns 404 when `ADMIN_TOKEN` is unset. |
| `POST /v1/feedback` | Bearer (site secret) | `{challenge_id, verdict: spam\|legit}` — the integrator's ground truth on a decision, scoped to its own site. Lands on the live decision row or, after the prune, on the pseudonymous training sample. 404 without `ADMIN_DB_PATH`. |
| `GET /v1/widget.js` | None | Widget entry point — the only asset URL integrators embed. Serves `captcha-widget.js` with its asset base rewritten to `/assets/<hash>/`, `Cache-Control: max-age=300`. `503` if `STATIC_DIR` has no readable bundle. |
| `GET /healthz` | None | Liveness probe. Returns `200 ok`. |
| `POST /v1/admin/outages` | Bearer (`ADMIN_TOKEN`) | Declare an outage window (`duration_secs`, or `start`+`end`; capped at 24h) so failover claims are honored for it. Mounted on the main router, not the dashboard's — failover must not require `ADMIN_DB_PATH`. 400 when failover is disabled. |
| `GET /v1/admin/outages` | Bearer (`ADMIN_TOKEN`) | Active outage windows plus accepted/refused failover counters. |
| `GET /v1/admin/sessions` | Bearer (`ADMIN_TOKEN`) | List recent puzzle/verify sessions for the dashboard. Only mounted when `ADMIN_DB_PATH` is set. |
| `GET /v1/admin/sessions/:id` | Bearer (`ADMIN_TOKEN`) | Detail for a single session. |
| `GET /v1/admin/stats` | Bearer (`ADMIN_TOKEN`) | Aggregate stats over the decision log (counts, tier/decision breakdowns) for the dashboard summary cards. |
| `GET /v1/admin/analytics?hours=&site_key=` | Bearer (`ADMIN_TOKEN`) | Windowed analytics for the dashboard's Analytics tab: time-bucketed traffic/outcome/tier series (dense, zero-filled), bot-probability histogram, browser-family breakdown, network-type + country breakdowns, per-signal fire counts. `hours` clamped to 1–720, optional `site_key` filter. |
| `GET /v1/admin/training?after_id=&limit=` | Bearer (`ADMIN_TOKEN`) | Keyset-paged pseudonymous training samples (`{samples, next_after_id}`), written by the retention prune. What bollwark-dx pulls. |
| `GET /v1/admin/sites` | Bearer (`ADMIN_TOKEN`) | List registered sites (no secrets) merged with per-site activity from the decision log. |
| `GET /v1/admin/sites/:id/activity?since=` | Bearer (`ADMIN_TOKEN`) | First and last solved challenge (`success = 1`) of one site, optionally at or after `since` (RFC 3339): `{first_verify_at, last_verify_at}`, both null until there is one. What bollwark-dx's `verify_setup` MCP tool polls. |
| `POST /v1/admin/sites/:id/rotate` | Bearer (`ADMIN_TOKEN`) | Issue a new `secret_key` for a site; old one invalidated immediately. |
| `PUT /v1/admin/sites/:id/name` | Bearer (`ADMIN_TOKEN`) | Rename a site (trimmed + length-checked like `POST /v1/sites`). A label only — no credential changes, no scoring changes. |
| `PUT /v1/admin/sites/:id/origins` | Bearer (`ADMIN_TOKEN`) | Replace a site's `allowed_origins` list (validated like `POST /v1/sites`) without rotating its secret. |
| `PUT /v1/admin/sites/:id/policy` | Bearer (`ADMIN_TOKEN`) | Replace a site's `SitePolicy` wholesale (`{}` clears every override) without rotating its secret. |
| `DELETE /v1/admin/sites/:id` | Bearer (`ADMIN_TOKEN`) | Delete a site. |
