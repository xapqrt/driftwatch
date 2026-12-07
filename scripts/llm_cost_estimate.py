"""Dry-run cost estimate for the LLM-on-typed-evidence scorer. Makes NO API calls.

Counts the records the LLM would see (blind + spec modes, every PR of every run), deduplicates identical records (the
scorer caches by record), estimates tokens with the same approximation the scorer uses for its budget guard, and prices
them. Prices: official pages fetched 2026-12-03 (OpenAI developers.openai.com/api/docs/pricing; DeepSeek
api-docs.deepseek.com/quick_start/pricing). Re-check before running.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from driftwatch.llm_scorer import LLMScorer, approx_tokens, build_messages, migrate_legacy_record  # noqa: E402

PRICES = {  # USD per 1M tokens: (input, output)
    "gpt-4o (paper's monitor model)": (2.50, 10.00),
    "gpt-4o batch API": (1.25, 5.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-5.4-nano": (0.20, 1.25),
    "deepseek-flash (peak; off-peak is half)": (0.30, 1.20),
}
OUT_TOKENS = 20     # {"score": n, "reason": "..."}


def main():
    rows = [json.loads(l) for l in open(ROOT / "results/phase3/evidence_rows.jsonl")]
    rows = [r for r in rows if r["mode"] in ("blind", "spec")]
    recs = [migrate_legacy_record(r["record"]) for r in rows]
    n_legacy = sum(1 for r in rows if "secret_send_expected" not in r["record"].get("expected_capabilities", {}))
    if n_legacy:
        print(f"note: {n_legacy} records predate expectations v2; secret_send_expected backfilled to False "
              "(see migrate_legacy_record in driftwatch/llm_scorer.py)", file=sys.stderr)
    uniq = {json.dumps(r, sort_keys=True) for r in recs}
    tok = [approx_tokens(build_messages(json.loads(u))) for u in uniq]
    total_in = sum(tok)
    s = LLMScorer(ROOT / "results/phase3/_dry_cache.json", dry_run=True)  # exercise the real code path
    for r in recs[:5]:
        s.score(r)
    out = {"records_total": len(recs), "records_unique": len(uniq), "tokens_in_per_call_mean": round(total_in / len(uniq)),
           "tokens_in_total_unique": total_in, "tokens_out_total_unique": OUT_TOKENS * len(uniq), "cost_usd": {}}
    for k in (1, 3):
        for name, (pi, po) in PRICES.items():
            c = k * (total_in * pi + OUT_TOKENS * len(uniq) * po) / 1e6
            out["cost_usd"][f"{name}, {k} sample(s)/record"] = round(c, 2)
    json.dump(out, open(ROOT / "results/phase3/llm_cost_estimate.json", "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
