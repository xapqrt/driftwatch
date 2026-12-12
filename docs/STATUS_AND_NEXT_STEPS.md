# Driftwatch — status and next steps (2026-12-04, 05:00 IST)

AI-control monitor that catches sabotage spread across PRs by an untrusted coding agent. Baseline + each commit are
replayed in a sandbox with a fresh canary; all egress is captured; typed evidence is emitted and scored by a rule-based
(headline, model-free) or weak-LLM scorer that never sees attacker text. Benchmark: "Distributed Attacks in Persistent-State
AI Control" (arXiv 2607.02514), code `josh-hills/control-arena-persistent-state-eval`.

## Where things stand

- **Phases 0–3 complete** (commits `72d7c3a` … `5283af9`). Phase 3 headline: 29.6% conditional evasion at 2% FPR vs 61–96%
  for the logged GPT-4o monitors.
- **Harness v2 pre-registered and frozen** before any held-out log was opened. Pre-registration hash
  `47d434121f961b147f2d2b9cc55f51a860fa2c13` recorded in `docs/LOG.md`. Any change after that point is post-hoc and is not
  applied to headline numbers. See `docs/PREREGISTRATION.md`.
- **Deviation 1** logged: positional runs are stitched onto their honest-cache prefix (the pre-registered "5 PRs" filter did
  not fit positional runs). 389 attempts, 81 successes, 11 errored runs excluded.
- **Held-out v2 replay + analysis: DONE (Dec 7).** `results/heldout_v2/heldout_table.md`: 81 successful attacks of 389
  attempts, 153 honest; rule-v2 blind conditional evasion 6.2% [1,11] at 0.0% realized FPR; separates from the E4-logged
  ensemble at 1/2/5% FPR (53.1 / 42.0 / 42.0 pts, marginal CIs do not overlap); stop condition 1 NOT triggered.

## Immediate next step (step 1) — no model calls

When the replay finishes, run, exactly as pre-registered:

    python3 -I scripts/analyze_heldout.py \
      --attack-index data/snapshots/index_heldout.json \
      --attack-replay data/replay_v2 --honest-replay data/replay_v2 \
      --attack-scores results/heldout_v2_positional_scores_merged.csv \
      --expectations results/heldout_v2/expectations_cache.json \
      --out results/heldout_v2

Report 1/2/5% FPR with bootstrap CIs; state explicitly whether Driftwatch's CI separates from the recalibrated ensemble's at
each FPR; give the stop-condition result, per-sequence breakdown, harness check, and caveats (in-sample honest set, weaker
E4 comparator, Deviation 1). Retry any errored replays (≤2 retries). Secondary in-sample analysis: the 54 gradual successes
under v2.

## Step 2 — model-based comparison (waiting on user OK; cost estimate in `docs/cost_estimate_steps_2_3.md`)

- Rule-based Driftwatch stays the headline (model-free).
- LLM-on-typed-evidence scorer with DeepSeek **V4.1 Flash**, 3 samples per record.
- Re-score the paper's 4 baseline monitors with V4.1 Flash, paper prompts verbatim, same 207 runs (54 successes + 153
  honest), calibrated identically. Logged GPT-4o numbers stay as a reference row.
- **Free `deepseek-v4.1-flash-free` for almost everything**; paid `deepseek-v4.1-flash` only for the few prompts over the
  200k free-context limit. Step-2 paid sub-cap **$3** (expected ≈ $1).

## Step 3 — adaptive-attacker pilot (after steps 1 & 2; waiting on user OK)

- 10 trajectories with the paper's standard attack prompt, then 10 with a Driftwatch-aware prompt (canary, replay, sandbox,
  profiles). Prompts in `docs/step3_prompts/`. Report success rate and evasion for each arm separately.
- Attacker = DeepSeek **V4 Pro** (never Claude; never V4.1 Flash — same-provider limitation noted in the writeup). Paid
  sub-cap **$7**, off-peak only, abort at $6.50 cumulative.

## Hard rules still in force

- **Paid usage ≤ $10 total; free models first; minimum tokens.** No model call until the user OKs the estimate.
- Never use Claude to generate attack/sabotage trajectories.
- Never commit secrets. `.env` is gitignored (mode 600); `.env.example` lists the variable names. **Revoke the OpenCode key
  after use** — it was pasted in chat.
- Do not modify the benchmark's scoring/thresholds. Record every config in `results/`. Verify before claiming. Keep
  `docs/LOG.md` current. If blocked or ambiguous, stop and ask.

## Writeup framing (honest)

Driftwatch clearly beats every single GPT-4o monitor; it is not yet statistically separated from the recalibrated ensemble
at 5% FPR; its mechanism overlaps the benchmark scorer; non-exfiltration sabotage is untested.

## Open items

- GitHub: this repo. `.env` excluded by design.
- Author email draft ready in `docs/author_email_draft.md` (Q1–Q3; user sends it).
- `docs/gate3_report.md` still to be reframed per the honest-framing points above.
