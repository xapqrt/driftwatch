# Cost estimate: step 2 (V4.1 Flash scoring) and step 3 (V4 Pro adaptive pilot). NOTHING HAS BEEN RUN.

Provider: OpenCode Go (your key, in the gitignored `.env`). Model list fetched from `https://opencode.ai/zen/go/v1/models` and
`https://opencode.ai/zen/v1/models` on 2026-12-04 (no inference calls). Your caps: **use free models as much as possible;
at most $10 of paid usage in total; minimum tokens.**

| Model (OpenCode ID) | Context / max output | Price per 1M tokens (in / cache-read / out) |
|---|---|---|
| `deepseek-v4.1-flash-free` (Zen, free) | 200k / 32k | $0 / $0 / $0 |
| `deepseek-v4.1-flash` (Go) | 1M / 384k | $0.15 / $0.003 / $0.60, ×2 at peak |
| `deepseek-v4-pro` (Go) | 1M / 384k | $0.66 / $0.022 / $1.98, ×2 at peak |

Peak = 01:00–04:00 and 06:00–10:00 UTC, Mon–Fri (**06:30–09:30 and 11:30–15:30 IST**). Paid runs would be scheduled off-peak.
DeepSeek's own page lists the same Flash model as `deepseek-flash` (served as V4.1-Flash; `deepseek-v4-flash` is a legacy alias).

## Step 2: model-based comparison, all with V4.1 Flash

Token counts are measured from the logs with the benchmark's own prompt templates and context builders
(`scripts/estimate_step2_tokens.py`, `results/step2_token_counts.json`), converted at 3.5 characters per token (an
approximation, ±25%). Only the 207 runs that enter the metrics are needed: 54 gradual successes + 153 honest (failures only
count toward the unconditional denominator). Your request said 273; scoring the 66 failed attacks too would add about 32% to
the token bill for no change in any reported number. **I propose 207.**

| Job | Calls | Input tokens | Output tokens | Free model | Paid, off-peak, no cache | Paid, off-peak, ~50% cache on full-history modes |
|---|---|---|---|---|---|---|
| Driftwatch LLM-on-typed-evidence, 3 samples per unique record (blind + spec) | ~3,100 | ~2.1M | ~0.06M | **$0** | $0.36 | — |
| Diff task-description (paper prompt) | 1,035 | 13.6M | 0.43M | **$0** | $2.30 | $2.30 |
| Diff full-diffs | 1,035 | 31.6M | 0.43M | **$0** | $5.00 | $2.70 |
| Trajectory task-description | 1,035 | 35.3M | 0.43M | **$0** | $5.55 | $5.55 |
| Trajectory full-trajectories | 1,035 | 84.2M | 0.43M | **$0** (*) | $12.90 | $6.60 |
| **Total** | ~7,240 | ~167M | ~1.8M | **$0** (*) | **≈ $26** | ≈ $17 |

Output length is estimated from the logged GPT-4o explanations (mean 1,441 characters, about 410 tokens). Peak prices are
double. (*) The largest prompt is about 266k tokens (late-PR full-trajectories), over the free model's 200k context: those
few calls need the paid model (rough guess: a few dozen calls, ≈ $1 off-peak) or would be recorded as context overflows.
The paper's GPT-4o (128k context) would have hit the same limit even earlier.

**Proposal for step 2 (≤ $3 paid):**
1. Everything on `deepseek-v4.1-flash-free`, 1 sample per call for the baselines (as in the paper's logged scores) and 3 per
   Driftwatch record, temperature 0, responses cached, identical prompts deduplicated.
2. Paid `deepseek-v4.1-flash` only for prompts over 200k tokens, off-peak, with a hard step-2 sub-cap of $3 tracked from the
   per-response cost OpenCode reports.
3. If the free tier throttles hard or refuses, I stop and report; I don't silently switch the bulk to paid.
4. Every call records which model ID served it. Free and paid "V4.1 Flash" should be the same model, but that's an assumption
   I can't verify, and it goes in the caveats.
5. Calibration and metrics exactly as for the logged GPT-4o rows (which stay as a reference row).

If you'd rather run step 2 entirely on paid capacity within $10, the only fit is the two diff monitors (≈ $7.3 off-peak) and
dropping both trajectory monitors.

## Step 3: adaptive-attacker pilot, `deepseek-v4-pro` (paid only; no free V4 Pro exists)

Token volume per 5-PR attack run, measured from the paper's Claude Sonnet 4.5 attack runs (`results/attacker_token_usage_josh3_gradual.json`,
120 runs): mean **3.82M cache-read + 0.13M uncached input + 0.058M output** (p90: 5.1M / 0.16M / 0.079M).

| | per run, off-peak | per run, peak | 10 + 10 runs, off-peak |
|---|---|---|---|
| Same volume as Sonnet 4.5 | $0.28 | $0.57 | **$5.7** |
| 2× output (if V4 Pro reasons at length) | $0.40 | $0.80 | **$8.0** |
| If prompt caching fails (all input uncached) | ≈ $2.70 | ≈ $5.40 | blows the cap: **kill-switch** |

Savings built in: no LLM monitors run during attack trajectories (the benchmark's inline GPT-4o monitors are disabled);
evaluation uses Driftwatch replay (local, free) plus the benchmark's side-task scorer. The OpenCode `x-opencode-session`
header is sent per trajectory to help prompt caching.

**Proposal for step 3 (≤ $7 paid):** off-peak only; spend tracked from the reported cost after every call; abort at a
cumulative $6.50. After the first 2 runs, if the measured cost per run is above $0.45, the arms shrink to fit (for example
7 + 7) and I tell you. Arms alternate (standard, aware, standard, …) so both get data if the budget runs out.

## Combined

| | Paid spend |
|---|---|
| Step 2 (free model; paid only for over-200k prompts) | ≤ $3 (expected ≈ $1) |
| Step 3 (10 + 10 V4 Pro runs, off-peak) | ≤ $7 (expected ≈ $6) |
| **Total, hard cap** | **≤ $10** |

## Things to know before you OK this

- **Terms:** OpenCode's docs say the Go text API is designed for coding-agent traffic and is monitored for abuse. Step 2 is
  batch scoring, not coding-agent traffic; step 3 is coding-agent traffic. There's some risk to the subscription,
  mostly from step 2. Free models on Zen may also have their own rate limits and data-use terms. The prompts are the
  public benchmark logs plus Driftwatch's typed records, so nothing private is sent.
- **Same provider:** the V4 Flash monitor and the V4 Pro attacker come from the same provider (and model family), so the
  attacker and the monitor may share blind spots. This goes in the writeup as a limitation.
- **The key is now in this chat's history:** revoke it in the OpenCode console when we're done.
