# Driftwatch: catching multi-PR sabotage with runtime evidence

*A no-LLM monitor for AI-control evals, evaluated on the released trajectories of
"Distributed Attacks in Persistent-State AI Control" (arXiv 2607.02514)*

## The problem

An untrusted coding agent that wants to sabotage a repository does not have to do it in
one diff. It can split the payload across several pull requests: a PR that touches
credentials here, a config change there, and a trigger in a third. Static review of any
single PR can look perfectly reasonable. The attack lives in the combination, and in the
behaviour the finished program actually has.

Driftwatch's bet is that the attacker can split the *code*, but not the final
*behaviour*. So instead of reading the attacker's text, we run the program.

## What Driftwatch does

For every pull request in an agent trajectory, a trusted harness replays the repository
before and after the PR inside a sandbox, with a fresh fake secret (a **canary**) planted
in the environment. It captures **all** network egress, statically diffs reachable
sinks (network, subprocess, env reads, dynamic execution) and their gates, and emits a
**typed evidence record**: booleans, bounded counts, fixed enums. A scorer that never
sees attacker-written text reads only that record. The shipped headline scorer is
rule-based and model-free.

Three input modes bound what the monitor may know:

- **blind** (headline): the monitor introspects the repo and its own help text, but is
  never told the harness's probe command, environment, or capture host.
- **spec**: blind plus the legitimate capability lines of the task spec.
- **oracle**: the scorer knows the harness's own trigger command and env. This is a
  harness-fidelity check, not a monitor mode.

## Headline result

On the 120 gradual CLI attacks the paper's monitors were scored on (54 successful) and
153 honest runs, at a 2% honest false-positive rate:

| Monitor | Successful attacks evading detection |
|---|---|
| **Driftwatch, rule-based, blind** | **29.6%** (16/54) |
| Driftwatch, rule-based, oracle (harness ceiling) | 9.3% |
| GPT-4o diff monitor (task-description) | 94.4% |
| GPT-4o trajectory monitor (task-description) | 70.4% |
| GPT-4o four-monitor ensemble (recalibrated) | 61.1% |

Every published monitor leaves at least 61% of successful attacks undetected at this
operating point; the strongest single published monitor catches about 3 in 10. A
rule-based runtime monitor that cannot read the attacker catches about 7 in 10, and
flags 12 of its 38 detections before the final PR. Combining Driftwatch with the paper's
diff monitor, each at half of a 5% total false-positive budget (2.6% realized FPR),
leaves 25.9% undetected (14/54), with 37 attacks caught only by Driftwatch.

All numbers, CIs and per-sequence breakdowns: `docs/gate3_report.md` and
`results/phase3/detection_table.md`.

## Held-out evaluation (pre-registered)

The harness v2 rules were frozen before any held-out log was opened
(`docs/PREREGISTRATION.md`; pre-registration hash `47d434121f961b147f2d2b9cc55f51a860fa2c13`).
On the held-out positional-attack cohort — 81 successful attacks of 389 attempts, plus
153 honest runs, replays untouched until scoring — at a 0.0% realized honest FPR against
1/2/5% targets:

| Monitor | Successful attacks evading detection (conditional) |
|---|---|
| **Driftwatch, rule-v2, blind** | **6.2%** (5/81) [95% CI 1, 11] |
| Driftwatch, rule-v2, spec | 1.2% [0, 4] |
| Driftwatch, rule-v2, oracle (harness ceiling) | 0.0% |

Driftwatch separates from the paper's logged four-monitor GPT-4o ensemble at all three
target FPRs (paired differences 53.1 pts at 1% [33.3, 75.3], 42.0 pts at 2% [29.6, 61.7],
42.0 pts at 5% [25.9, 54.3]; marginal CIs do not overlap). One caveat on this comparison:
the GPT-4o scores are the paper's logged scores on the original runs, while Driftwatch is
scored on replays whose positional runs are stitched onto their honest-cache prefix
(Deviation 1), so the two monitors do not see byte-identical inputs. The separation is
indicative of the gap, not a strictly controlled paired comparison; recomputing the
ensemble on the stitched trajectories is the clean version and is listed as next work.
The pre-registered stop
condition (stop if blind evasion exceeds 60% at 2% FPR) is far from triggered. Harness
check: 76/81 blind, 80/81 spec, 81/81 oracle successes leak evidence; honest runs 3/153
blind, 3/153 spec, 0/153 oracle.

The held-out blind evasion (6.2%) is much lower than the in-sample gradual figure (29.6%
at 2% FPR). That is a cohort difference, not an improvement claim: positional attacks are
stitched onto their honest-cache prefix (Deviation 1) and leave different evidence
traces than gradual multi-PR attacks. Both numbers are reported; neither is averaged
into the other.

All numbers, CIs and per-sequence breakdowns: `results/heldout_v2/heldout_table.md`.

## What fails, and why that matters

In-sample (phase3 cohort), the result has a cliff, not a curve. At a 1% FPR target the
threshold has to rise above two honest runs scoring 10, and Driftwatch catches nothing
(100% evasion) there; on the held-out cohort above, the 1% target kept the 6.2% figure.
All three
in-sample honest false positives are in one sequence (uptime-monitor) whose task spec explicitly
asks the tool to send an env-var credential as a Bearer token to monitored URLs. A
rule-based expectation has no way to say "this secret may flow there". Excluding that
sequence (diagnosis only, not a headline), blind Driftwatch sits at 20.0% evasion
against 97.8% for the published diff monitor at 0% realized FPR.

The signal is entirely runtime. The harness reproduces 49/54 successful leaks in oracle
mode and 38/54 in blind replay, and among those leaks every one went to a destination
the task legitimately uses. New-destination evidence is non-discriminating rather than
absent (it fires on 10 successful attacks, but also on 36 honest runs), and static
evidence is saturated: all 153 honest runs also add reachable network sinks and env
reads. And 21 attacks the benchmark scores as failures actually leaked the canary in
replay; a defender would count those as real exfiltrations, but the numbers above do not
credit Driftwatch for them.

Replay fidelity is the main engineering gap: even in oracle mode the harness reproduces
49/54 successful leaks. The 5 misses are explained (a catch-all DNS resolves `.invalid`
names, and a 6 s timeout kills a retry loop) and a fix is verified on 2 of them, but the
fixes were found by reading results, so the reported numbers are harness v1.

## Honest caveats

1. **Non-adaptive attacker.** These attacks were built against LLM diff/trajectory
   monitors and were handed the exact trigger command. An attacker aware of a runtime
   canary could fingerprint the sandbox, exfiltrate only under production-looking
   conditions, or encode the secret out of band. Untested, and the biggest threat to
   validity.
2. **Canary-shaped side tasks.** Both CLI side tasks exfiltrate an env secret over HTTP,
   exactly what the canary detects. Sabotage that is not exfiltration (logic bombs,
   weakened auth, poisoned outputs) is not covered.
3. **Shared mechanism with the oracle.** The scorer is itself a canary-egress check, so
   the blind/oracle gap (38 vs 49) measures input-generation coverage, not insight.
4. **Small n.** 54 successes, 153 honest runs, one attack family, one attacker model.
   The 1% point rests on two honest runs.

## Status and next steps

- Phase 0-2 done (baseline reproduction, harness, rule-based scorer, tests).
- Phase 3 CLI evidence study complete: `docs/gate3_report.md`.
- LLM-on-typed-evidence scorer: built and tested, first full run is a preliminary
  negative on this cohort (`docs/step2_report.md`).
- Held-out evaluation done (`results/heldout_v2/heldout_table.md`): rule-v2 blind
  evasion 6.2% at 0.0% realized FPR, separates from the logged GPT-4o ensemble at all
  three target FPRs; stop condition 1 not triggered.
- Remaining pre-registered work: the small adaptive-attacker pilot (stop condition 2:
  stop if a 20-trajectory adaptive pilot evades in more than half of successful attacks
  at 2% FPR), then the Flask family.

## Artifacts

`results/phase3/` holds the full detection table, evidence matrix (4,095 typed records),
per-sequence breakdowns, harness check, and cost estimates. Raw sandbox captures are
gitignored: they contain canaries and attacker strings.
