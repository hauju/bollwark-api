---
paths:
  - "src/failover/**"
  - "scripts/check-public-endpoint.sh"
  - "e2e/tests/failover.spec.ts"
  - "INTEGRATION.md"
---

# Client failover

- **`failover/`** — Client failover. `FailoverGuard` decides whether to honor a widget-minted "I couldn't reach you" claim at `/v1/verify`, so this service's downtime doesn't take every embedding form down with it. Off by default (`FAILOVER_ENABLED`). A claim is **unauthenticated by construction** — during an outage nothing could have been signed — so honoring one is a deliberate fail-open bounded by four things: an **attested outage window** must be open, acceptance keys on *now* (never the client's forgeable `issued_at`, so a closed window can't be reopened by backdating), a per-site rate cap, and the browser-local honeypot + behaviour blob still being scored (a flatline+`webdriver` claim is refused *inside* a window). Windows come from two sources: a **heartbeat gap** persisted to `FAILOVER_STATE_PATH` and detected at boot (crashes, OOM kills, deploys), and **operator-declared** windows via `POST /v1/admin/outages` — which covers the mode a heartbeat structurally cannot see, an intact process behind a broken edge (the Traefik self-signed-cert incident `scripts/check-public-endpoint.sh` exists for; that script declares the window itself when `MONITOR_ADMIN_TOKEN` is set). Every acceptance sets `failover: true` on the verify response and emits a WARN, so integrators can accept-but-flag. Two failure modes it deliberately can't cover — the widget script never loading, and the integrator's backend not reaching `/v1/verify` — are documented as integrator-side patterns in `INTEGRATION.md`.
