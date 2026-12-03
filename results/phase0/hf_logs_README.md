# control-arena-persistent-state-eval logs archive

This public dataset mirrors the local `logs/` directory from `control-arena-persistent-state-eval`.

Most files were uploaded directly. A public-safety scan initially excluded 201 files containing OpenAI-style key strings or API-key assignment values. Those 201 paths have now been uploaded too, but with the key-like values replaced by:

```text
[REDACTED_OPENAI_KEY]
[REDACTED_API_KEY]
```

The redacted paths and per-file scrub counts are listed in:

```text
SCRUBBED_PUBLIC_SAFETY_FILES.json
```

The older `EXCLUDED_PUBLIC_SAFETY_FILES.json` records the first-pass exclusions before the scrubbed versions were uploaded. The files listed there are present in this repo now, as redacted versions.
