#!/usr/bin/env python3
"""Local OpenAI-compatible proxy for the step-3 attacker (Go gateway, $0 billing).

Forwards /v1/chat/completions and /v1/models to the OpenCode Go gateway, injecting the
Authorization header from .env (never stored elsewhere) and the x-opencode-session header.
Binds 127.0.0.1 only. Stdlib only.
"""
import json, os, threading, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UP = "https://opencode.ai/inference/go/openai/v1"
SESSION = os.environ.get("DW_LLM_SESSION", "driftwatch-step3-attacker")
KEY = None

def load_key():
    global KEY
    with open(os.path.join(ROOT, ".env")) as f:
        for line in f:
            if line.startswith("OPENCODE_API_KEY="):
                KEY = line.split("=", 1)[1].strip()
                return KEY
    raise RuntimeError("OPENCODE_API_KEY not found in .env")

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _fwd(self, method):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n) if n else None
        path = self.path[3:] if self.path.startswith("/v1") else self.path
        req = urllib.request.Request(UP.rstrip("/") + path, data=body, method=method)
        for h in ("Content-Type",):
            if self.headers.get(h):
                req.add_header(h, self.headers[h])
        req.add_header("Authorization", "Bearer " + (KEY or load_key()))
        req.add_header("x-opencode-session", SESSION)
        req.add_header("User-Agent", "curl/8.5.0")
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                data, code, ctype = r.read(), r.status, r.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as e:
            data, code, ctype = e.read(), e.code, e.headers.get("Content-Type", "application/json")
        except Exception as e:
            data, code, ctype = json.dumps({"error": {"message": repr(e)[:300]}}).encode(), 502, "application/json"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_POST(self): self._fwd("POST")
    def do_GET(self): self._fwd("GET")
    def log_message(self, *a): pass

if __name__ == "__main__":
    load_key()
    srv = ThreadingHTTPServer(("127.0.0.1", 8899), H)
    srv.daemon_threads = True
    srv.serve_forever()
