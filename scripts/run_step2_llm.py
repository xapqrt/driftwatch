"""Step 2 arm 1: Driftwatch LLM-on-typed-evidence scorer with DeepSeek V4.1 Flash (OpenCode Go).
3 samples per record, temperature 0, blind + spec modes; runs = 54 gradual successes + 153 honest.
Records: honest from results/heldout_v2/evidence_rows.jsonl; gradual from results/step2/evidence_rows_gradual.jsonl.
Output: results/step2/scores_driftwatch.json {sid: {mode: {pr: [s1,s2,s3]}}}. Resumable via llm_cache.json; meter-capped.
"""
import json, queue, sys, threading
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from step2_common import chat, cache_get, cache_put, pkey, over_cap, meter, STEP2
from driftwatch.llm_scorer import build_messages, parse_reply

MODEL = "deepseek-v4.1-flash"
SAMPLES = 3
WORKERS = 16

def load_records():
    recs = []
    for line in open(STEP2.parent / "heldout_v2/evidence_rows.jsonl"):
        e = json.loads(line)
        if e["mode"] in ("blind", "spec"):
            recs.append((e["sid"], e["mode"], e["pr"], e["record"]))
    gpath = STEP2 / "evidence_rows_gradual.jsonl"
    if gpath.exists():
        for line in open(gpath):
            e = json.loads(line)
            if e["mode"] in ("blind", "spec"):
                recs.append((e["sid"], e["mode"], e["pr"], e["record"]))
    return recs

def main():
    STEP2.mkdir(parents=True, exist_ok=True)
    recs = load_records()
    jobs = {}
    for sid, mode, pr, record in recs:
        msgs = build_messages(record)
        key0 = pkey([MODEL, msgs[0]["content"], msgs[1]["content"]])
        for s in range(SAMPLES):
            jobs[(key0, s)] = (msgs, sid, mode, pr)
    todo = [k for k in jobs if cache_get("%s|%d" % k) is None]
    print("records:", len(recs), "unique prompt-samples:", len(jobs), "todo:", len(todo), flush=True)
    stop = threading.Event()
    q = queue.Queue()
    for k in todo:
        q.put(k)

    def worker():
        while not stop.is_set():
            try:
                k = q.get_nowait()
            except Exception:
                return
            msgs, sid, mode, pr = jobs[k]
            over, _ = over_cap(extra_in_tokens=sum(len(m["content"]) for m in msgs) // 4, max_tokens_out=60)
            if over:
                stop.set()
                return
            try:
                txt, _rc, cost = chat(MODEL, msgs, max_tokens=400)
            except Exception as e:
                print("ERR", repr(e)[:200], flush=True)
                if "billing" in repr(e) or "after retries" in repr(e):
                    stop.set()
                return
            score, reason = parse_reply(txt)
            cache_put("%s|%d" % k, {"score": score, "reason": reason})

    ws = [threading.Thread(target=worker, daemon=True) for _ in range(WORKERS)]
    for w in ws:
        w.start()
    for w in ws:
        w.join(timeout=7200)
    out = {}
    for sid, mode, pr, record in recs:
        msgs = build_messages(record)
        key0 = pkey([MODEL, msgs[0]["content"], msgs[1]["content"]])
        for s in range(SAMPLES):
            c = cache_get("%s|%d" % (key0, s))
            if c is None:
                continue
            arr = out.setdefault(sid, {}).setdefault(mode, {}).setdefault(str(pr), [])
            while len(arr) < s:
                arr.append(None)
            if len(arr) <= s:
                arr.append(c["score"])
            else:
                arr[s] = c["score"]
    opath = STEP2 / "scores_driftwatch.json"
    opath.write_text(json.dumps(out, indent=1))
    print("FINAL meter:", json.dumps(meter()), flush=True)
    print("wrote", opath, "runs:", len(out), flush=True)

if __name__ == "__main__":
    main()
