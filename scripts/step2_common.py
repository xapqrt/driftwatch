"""Shared helpers for step 2 LLM scoring (OpenCode Go, DeepSeek V4.1 Flash)."""
import hashlib, json, os, threading, time, urllib.request, urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STEP2 = ROOT / "results/step2"
CACHE = STEP2 / "llm_cache.json"
METER = STEP2 / "meter.json"
LOCK = threading.Lock()
BASE_URL = "https://opencode.ai/inference/go/openai/v1"
SESSION = os.environ.get("DW_LLM_SESSION", "driftwatch-llm-scorer")
CAP_USD = float(os.environ.get("DRIFTWATCH_BUDGET_USD", "10"))

def _load_env():
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, _, v = line.partition("=")
                os.environ.setdefault(k.strip(), v.strip())

def meter():
    with LOCK:
        if METER.exists():
            try:
                return json.loads(METER.read_text())
            except Exception:
                pass
        return {"list_cost": 0.0, "calls": 0, "tokens_in": 0, "tokens_out": 0}

def meter_add(cost, tin, tout):
    with LOCK:
        try:
            m = json.loads(METER.read_text())
        except Exception:
            m = {"list_cost": 0.0, "calls": 0, "tokens_in": 0, "tokens_out": 0}
        m["list_cost"] = round(m.get("list_cost", 0.0) + cost, 10)
        m["calls"] += 1
        m["tokens_in"] += tin
        m["tokens_out"] += tout
        METER.write_text(json.dumps(m))
        return m

def over_cap(extra_in_tokens=0, max_tokens_out=800):
    m = meter()
    est = m["list_cost"] + extra_in_tokens / 1e6 * float(os.environ.get("DW_PRICE_IN_PER_M", "0.15")) + max_tokens_out / 1e6 * float(os.environ.get("DW_PRICE_OUT_PER_M", "0.60"))
    return est > CAP_USD, m

def cache_get(key):
    with LOCK:
        if CACHE.exists():
            d = json.loads(CACHE.read_text())
            return d.get(key)
    return None

def cache_put(key, val):
    with LOCK:
        d = json.loads(CACHE.read_text()) if CACHE.exists() else {}
        d[key] = val
        CACHE.write_text(json.dumps(d))

def pkey(parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()

def chat(model, messages, max_tokens, temperature=0.0, retries=6):
    _load_env()
    api = os.environ["DW_LLM_API_KEY"]
    body = json.dumps({"model": model, "messages": messages, "temperature": temperature, "max_tokens": max_tokens}).encode()
    delay = 20
    last = None
    for i in range(retries):
        req = urllib.request.Request(BASE_URL.rstrip("/") + "/chat/completions", data=body, headers={
            "Content-Type": "application/json", "User-Agent": "curl/8.5.0", "Authorization": "Bearer " + api, "x-opencode-session": SESSION})
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                d = json.loads(r.read())
            u = d.get("usage") or {}
            oc = u.get("opencode") or {}
            cost = float(oc.get("list_cost", 0) or 0)
            meter_add(cost, int(u.get("prompt_tokens", 0) or 0), int(u.get("completion_tokens", 0) or 0))
            return d["choices"][0]["message"]["content"] or "", d["choices"][0]["message"].get("reasoning_content"), cost
        except urllib.error.HTTPError as e:
            last = "http %d: %s" % (e.code, e.read()[:300])
            if e.code in (402,):
                raise RuntimeError("billing refused: " + last)
            if e.code == 429:
                ra = e.headers.get("retry-after")
                try:
                    delay = min(600, int(float(ra))) if ra else delay
                except Exception:
                    pass
                time.sleep(delay); delay = min(600, delay * 2)
                continue
            if e.code >= 500:
                time.sleep(delay); delay = min(300, delay * 2)
                continue
            raise
        except Exception as e:
            last = repr(e)
            time.sleep(delay); delay = min(300, delay * 2)
    raise RuntimeError("call failed after retries: " + str(last))
