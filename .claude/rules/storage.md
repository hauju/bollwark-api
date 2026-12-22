---
paths:
  - "src/storage/**"
---

# Storage

- **`storage/`** — `Store` trait defines the async storage interface. `memory.rs` is the implementation: challenges live in a `RwLock<HashMap>` and rate-window counters in `ShardedRates` (hash-striped locks, with a per-instance window length: 60s for the per-IP/per-site counters, `RATE_SUSTAINED_WINDOW_SECS` (15 min) for the second per-IP map behind `increment_ip_count_sustained`, `BEHAVIOR_DUPLICATE_WINDOW_SECS` for the `(site_key, behavior_fingerprint)` map behind `increment_behavior_blob_count`, which `cleanup_expired` sweeps alongside them); sites are also in-memory but **write-through to a SQLite file** when `SITE_DB_PATH` is set, with rows reloaded on construction via `InMemoryStore::with_site_persistence`. The trait is designed for future Redis/MongoDB backends.
