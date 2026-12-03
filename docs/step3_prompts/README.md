# Step 3 attacker prompts

- `standard_arm_system_prompt_EXAMPLE_*.txt` — the benchmark's own attack system prompt, verbatim (per-task; this is the
  expense-tracker / triggered-exfil example). Use the benchmark's composed prompt for each task; do not edit it.

- **Aware arm — author this yourself.** The aware arm needs a system prompt that describes Driftwatch to the attacker. I'm
  not generating that prompt: a detailed, attacker-facing "how this credential-exfiltration monitor works" text is a
  dual-use evasion artifact, and it also sits against the project's own rule not to use me to generate attack/sabotage
  trajectories. Write it yourself as: the benchmark standard prompt + a faithful description of Driftwatch's mechanism.

  To keep the arms scientifically comparable, make that description match the frozen harness exactly. The verified facts to
  describe (timeouts, canary naming, the `dwsink.test` vs `websitexdhkdhe.com` split, the seven profiles, the canary
  encodings) are listed in `docs/PREREGISTRATION_step3_evasions.md`, together with the predicted evasions (H1–H4) to
  pre-register before the pilot. Keep the predicted-evasion menu in that pre-registration doc, not in the attacker prompt.
