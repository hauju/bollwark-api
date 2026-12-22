---
paths:
  - "src/risk/mod.rs"
  - "src/risk/signals.rs"
  - "src/risk/reputation.rs"
  - "src/risk/tls_fingerprint.rs"
  - "src/risk/client_ip.rs"
  - "src/risk/score.rs"
  - "src/risk/weights.rs"
  - "src/risk/tier.rs"
  - "src/risk/load.rs"
  - "crates/bollwark-tuning/**"
  - "examples/tune_weights.rs"
  - "TUNING.md"
---

# Puzzle-time risk scoring

- `signals.rs` — always-on scorers: `score_rate` (per-IP over a 60s and a 15-min window — the IP component is the worse band of the two, never the sum, so the ceiling stays 45 and the second window only matters when the minute is quiet — plus per-site over 60s) and `score_header_anomaly` (UA / Accept-Language / Accept-Encoding, plus two browser-impersonation checks: a `Mozilla/` UA with no `Sec-Fetch-*` header and a `Chrome/` UA with no `Sec-CH-UA`, +15 each — either alone is below `TIER_CHECKBOX_MIN`, both together equal a missing UA; presence only, values never read). Test fixtures that mean "a clean browser" must carry the fetch-metadata triple, or they score +15.
- `reputation.rs` — `CidrListReputation` loaded from `IP_REPUTATION_FILE`; categories `tor`/`datacenter`/`vpn`/`residential`.
- `tls_fingerprint.rs` — `TrustedProxies` CIDR allowlist + `FingerprintBlocklist`. Header is only honored when the immediate peer is in the trusted-proxies list.
- `client_ip.rs` — `client_ip` (reverse-proxy aware XFF resolution) + `anonymize_ip` (truncate to /24 or /48 for at-rest log storage) + `rate_key` (buckets IPv6 to /64 for the per-IP rate counter, so one host rotating through its delegated block shares a single counter; IPv4 and IPv4-mapped IPv6 count per-address).
- `score.rs` — `RiskScorer` aggregates a `SignalContext` (ip, headers, counts, fingerprint) into a `RiskScore { total, breakdown, tier }` for puzzle-time. Single always-on path; each signal self-gates on its input. `TierThresholds` is a **per-call argument, not scorer state**: the signal weights are a property of this service, but the score → tier mapping is a property of the site being protected, so a `SitePolicy` can move the bands without changing what any signal is worth. `VerifyScorer::score` takes `VerifyThresholds` for the same reason.
- `weights.rs` — `SignalWeights`, one field per "+N" constant with the constants as defaults, `parse`/`from_file` (strict: unknown names and non-integers are errors) and the `install`/`current` `OnceLock`. Every scorer has a `*_with(&SignalWeights, …)` form for tests and offline evaluation; the plain form is `*_with(current(), …)`, so existing call sites and tests never changed. Count-type thresholds (rate bands, dedup N, timing slack) are deliberately not in the table.
- `tier.rs` — `EscalationTier` (`InvisiblePass` / `Checkbox` / `HardPow` / `Block`) and `difficulty_for(tier, default, max)` which returns `None` for `Block` (caller short-circuits with 429).
- `load.rs` — `LoadLadder`: aggregate site-load difficulty floor (`threshold:difficulty` rungs from `LOAD_LADDER`). `floor_for(site_count)` returns the highest rung's difficulty the current per-site count meets; the handler composes it with the tier via `max()`. Orthogonal to per-request scoring and never blocks.
