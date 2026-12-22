---
paths:
  - "src/dashboard/**"
  - "static/admin.html"
---

# Validation dashboard

- **`dashboard/`** — Validation dashboard. `log.rs` (`DecisionLog`) owns a writer thread that drains an unbounded channel into SQLite. `query.rs` (`Sessions`) opens read-only connections in `spawn_blocking` for list/detail queries; database is in WAL mode so reads run concurrent with writes. `routes.rs` defines `GET /v1/admin/sessions` and `/sessions/:id` behind a bearer-token check. `types.rs` holds the per-decision records (`PuzzleRecord`, `VerifyRecord`) emitted from handlers and the JSON DTOs returned to the dashboard. `geo.rs` (`GeoIp`) wraps an optional `maxminddb` Country reader; the writer thread uses it to stamp the `country` column at insert time (see `GEOIP_DB_PATH` in `configuration.md`). The dashboard HTML is `static/admin.html` (vanilla JS, no build step).
