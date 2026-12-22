---
paths:
  - "src/puzzle/**"
---

# Puzzle engine

- **`puzzle/`** — Core puzzle engine. `Challenge` carries **two** timestamps and they must not be conflated: `created_at` anchors `expires_at` and the decision log, while `dwell_since` anchors the verify-time time-on-page band and is *inherited* across the widget's pre-expiry refresh (`refresh_of` on `GET /v1/puzzle`, honoured only when the cited challenge exists and is same-site; a miss is ignored, never an error). Before that split, a refresh reset the dwell clock, so a five-minute dwell submitting just after a background refresh scored — and logged — as a 400ms submission. The citation is deliberately a *proof of possession* of a live same-site challenge rather than a client-reported dwell or an "I refreshed" flag: lying costs nothing, holding a real challenge for N seconds costs N seconds, which is the same capability as simply keeping the original to its TTL. The cited challenge is **not** consumed — a submit racing the refresh must not 404. `challenge.rs` generates and verifies PoW puzzles: `generate()` + `verify()` dispatch on `Algorithm` (SHA-256 via `compute_sha256` or Argon2id via `compute_argon2id`) and reuse `has_leading_zero_bits()` for both. `solve_challenge()` / `solve_argon2id_challenge()` are brute-force solvers used only in tests.
