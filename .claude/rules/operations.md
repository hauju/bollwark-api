---
paths:
  - "src/main.rs"
  - "src/dashboard/log.rs"
  - "src/storage/memory.rs"
  - "scripts/**"
  - "justfile"
  - "Dockerfile"
  - ".github/workflows/**"
---

# Operational notes

- `main.rs` installs SIGINT + SIGTERM handlers and serves with `with_graceful_shutdown`, so in-flight requests drain on stop; the decision-log writer is then flushed (`DecisionLog::flush`, a FIFO drain barrier) so records from those requests land on disk instead of dying with the process. `/healthz` is the liveness probe.
- **Client failover** (`FAILOVER_ENABLED`, off by default) keeps embedding forms submittable through an outage. See `failover.md`; the load-bearing operational fact is that `FAILOVER_STATE_PATH` must live on a volume that survives restarts, or nothing can ever be attested. `main.rs` loads the guard (and attests any boot-time heartbeat gap) **before** the listener binds, since visitors arrive the moment we're reachable again.
- **External TLS/uptime monitor.** `/healthz` only proves the app is up *inside* the container — it can't see a reverse-proxy failure. The public deployment is fronted by Coolify's Traefik, which manages the Let's Encrypt cert; when ACME issuance fails, Traefik silently falls back to its **default self-signed cert**, so browsers refuse `captcha-widget.js` and every embed breaks while the app still looks healthy. `scripts/check-public-endpoint.sh` checks the **public** URL with full TLS verification (assets return 2xx over a valid, non-self-signed, non-near-expiry chain). It is **manual only** — run it with `just monitor`; the scheduled GitHub Actions workflow that ran it every 15 min was removed, so nothing watches the public cert automatically. `MONITOR_PATHS` overrides which paths are fetched, which matters because the marketing apex has no `/healthz` and instances predating `/v1/widget.js` must be checked with the `/static/` paths only. `MONITOR_WEBHOOK` still posts a Slack/Discord alert on failure. **Fix when it fires:** the cert is Coolify/Traefik-managed, not in this repo — re-issue the certificate / re-trigger ACME for the captcha domain in Coolify.
- The decision-log channel is **bounded** (capacity 8192). The hot path uses `try_send`; on `Full` the record is dropped and a counter increments. Power-of-two thresholds emit a WARN so a sustained backlog is visible without log spam. The counter is also surfaced as `dropped_records` in `GET /v1/admin/stats` (merged in by the handler from the writer's live counter — the DB can't record rows that were dropped before insert). The writer thread drains the channel in batches (up to `MAX_INSERT_BATCH`) and commits each batch in a single transaction, so a burst costs a handful of fsyncs instead of thousands.
- Per-IP / per-site rate counters live in `ShardedRates` (16 hash-striped `RwLock<HashMap>` stripes each) rather than one global lock per map, so concurrent requests for different keys don't serialise on a single writer. `cleanup_expired` sweeps every stripe. The 15-min per-IP window and the verify-time behaviour-blob dedup map are further instances of the same structure; the latter's entries are only created *after* a valid proof of work, so growing it costs an attacker one solve per entry.
- The service is cookie-free: no `Set-Cookie` is ever issued and no request cookie is read, so cross-origin embeds need no `SameSite`/credentials handling.
- With the default `argon2id`, `DEFAULT_DIFFICULTY` defaults to `5` (algorithm-aware, see `configuration.md`); with `sha256` it's `18` to keep low-end mobile in the few-seconds range. Tests still use `8` (sha256) / `4` (argon2id) for speed.
