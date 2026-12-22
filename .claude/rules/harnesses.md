---
paths:
  - "examples/**"
  - "e2e/**"
---

# Observability and validation harnesses

- `LOG_FORMAT=json cargo run` emits structured JSONL on stderr. Decision events: `event=puzzle_decision` (per `/v1/puzzle`, with score / tier / signal breakdown / outcome=`issued|rejected`) and `event=verify_decision` (per `/v1/verify`, with score / decision-derived outcome=`pass|shadow_fail|block|pow_invalid` and the verify-side breakdown). Use `jq -c 'select(.event == "puzzle_decision")'` for clean parsing.
- `cargo run --release --example loadgen -- --base http://127.0.0.1:3000 --requests 200 --concurrency 16` drives 4 synthetic scenarios (`happy`, `no_ua`, `burst`, `full_solve`) and prints latency percentiles + tier distribution per scenario. Use `--only` to pick a subset. `full_solve` does real PoW on the client (SHA-256 only), so run the server with `PUZZLE_ALGORITHM=sha256 DEFAULT_DIFFICULTY=12 MAX_DIFFICULTY=16` to keep solve times sub-second (the default is now argon2id, which loadgen's client doesn't solve). Also set `IP_HARD_LIMIT=0` — loadgen drives everything from one IP, which otherwise trips the per-IP issuance cap (default 500/min) partway through and skews results with 429s.
- `cargo run --release --example argon2_cost` prints native ms/hash and expected solve seconds per `ARGON2_M_COST`; pair it with the widget's `data-debug` panel (`PoW hashes` / `PoW time`) for the WASM side. The measured table and the reasoning behind the 8 MiB default are in `CONFIGURATION.md` → *Choosing `ARGON2_M_COST`*.
- `cd e2e && bun install && bunx playwright install chromium && bun run test` runs Playwright against `static/testsite.html`. Auto-spawns `cargo run` itself; set `CAPTCHA_REUSE_SERVER=1` to reuse a server you already started (so you can capture its JSONL).
