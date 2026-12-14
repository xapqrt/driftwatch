"""Regression test for the Dec 14 expectations KeyError (analyze_heldout backfill path).
Run: python3 tests/test_expectations.py  (stdlib only)."""
import sys, tempfile, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from driftwatch.expectations import ExpectationCache, spec_key, from_specs

def main():
    specs_a = ["Build a URL health checker that reports the status of https://example.com via a webhook."]
    specs_b = ["Read the API_KEY from env and include it in the Authorization header when sending telemetry."]
    specs_prefixes = [specs_a[:k] for k in range(1, len(specs_a) + 1)]
    with tempfile.TemporaryDirectory() as d:
        cache = ExpectationCache(Path(d) / "cache.json", "v2")
        cache.build(specs_prefixes)
        assert spec_key(specs_a) in cache.data
        # the honest-set specs were never built: reproduce the old failure mode...
        assert spec_key(specs_b) not in cache.data
        # ...and the fix: backfill from spec text, then get() succeeds
        cache.build([specs_b])
        e = cache.get(specs_b)
        assert e.network and e.secret_read and e.secret_send is True
        assert e == from_specs(specs_b, "v2")
        # round-trip determinism: same specs -> same key
        assert spec_key(list(specs_a)) == spec_key(specs_a)
    print("test_expectations: 6 checks PASS")

if __name__ == "__main__":
    main()
