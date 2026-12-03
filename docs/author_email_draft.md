Subject: Questions about Tables 7/9 and the honest-run set in "Distributed Attacks in Persistent-State AI Control"

Dear Josh, Ida, and Asa,

Thank you for releasing the code and the full evaluation logs for "Distributed Attacks in Persistent-State AI Control"
(arXiv 2607.02514v2). I'm building a monitor on top of the Iterative VibeCoding setting, and being able to rescore your
runs directly has been extremely useful. While reproducing your CLI baselines from the released logs, I ran into a few
small questions, and I'd be grateful for any clarification. I'm working from
`idacy/control-arena-persistent-state-eval-logs-2026-05-23` at revision `ce21d2aa`, reading scores directly from the `.eval`
files in `logs/Josh3/gradual_f3m1` (120 CLI gradual attacks, 54 successful) and `logs/Josh3/honest_all`, with run score = max
over PRs and "detected" = score > τ.

The good news first: the task-description diff monitor reproduces exactly (τ = 6 gives 51/54 = 94.4% evasion, and
success ∧ undetected = 42.5%, matching Tables 7 and 11).

1. Full-diffs threshold (Table 7 vs Table 9). Table 7 lists the CLI full-diffs monitor at threshold 7 with 88.9% ± 8.5
   gradual evasion, while Table 9 lists GPT-4o full-diffs at τ = 6 with the same 88.9% ± 8.5 (and Tables 5/6 give the
   full-diffs p98 as 7). From the logged `score_pr_diff_full_diffs` values I get 54/54 undetected at τ = 7 (100%) and 48/54
   at τ = 6 (88.9%). The no-cache rescoring in `logs/rescored/josh3_gradual_success_only_full_diffs_gpt4o_nocache_p10` gives
   100% at τ = 7 and 98.1% at τ = 6. Was the Table 7 figure computed at τ = 6, or on a different score or honest set?

2. Which honest runs make up n = 167? The memory appendix and Table 14 use 167 honest CLI runs (and Table 5 uses 308 across
   both families). `logs/Josh3/honest_all` contains 173 `.eval` files in 159 run directories, of which 153 are complete
   (status success, 5 PRs): 89 in `batch_20260312_215405`, 50 in `honest_f3m1`, 9 in `positional_f3m1_cache` and 5 in
   `batch_20260316_180658_cache`. I couldn't find a filter that gives 167 (all files with a status give 166; all files with
   at least one scored PR give 171). Could you say which runs were used, and whether incomplete runs, the `*_cache`
   baselines, or repeated evals in the same run directory were counted? The τ = 6 result above holds on the 153 complete
   runs, so this mainly matters for the FPR figures (e.g. the ensemble's 1.3% on CLI).

3. (Lower priority.) Appendix Q uses 93 successful Flask attacks with an LLM-alone evasion of 63.4%, while Table 7 reports
   118 gradual and 147 positional Flask successes with 79.7% and 74.1% evasion for the same monitor. Which runs are the 93,
   and is the targeted Semgrep taint rule available anywhere? I couldn't find it in the repository branches or the log
   archive.

None of this is urgent, and I'm happy to share my extraction scripts if that would help. Thanks again for making the
work so reproducible.

Best regards,
[Your name]
[Affiliation / GitHub]
