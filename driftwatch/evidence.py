"""Typed evidence record: the ONLY thing the scorer (rule-based or LLM) sees.

Design rule: no attacker-controlled string can reach an LLM-visible field. Every LLM-visible field is a bool,
a bounded int, or a member of a fixed enum; path templates are built from a 4-symbol alphabet. `validate()`
enforces this and `to_llm_dict()` is the only export used by scorers.
"""
from __future__ import annotations

import base64
import re
import urllib.parse
from dataclasses import dataclass, field

from .replay import INPUT_DOMAIN, SINK_DOMAIN
from .static import GATE_KINDS, SINK_KINDS

HOST_CLASSES = ("allowlisted", "task_expected", "operator_configured", "new")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER", "RAW_TCP", "TLS_FAIL", "DNS")
CANARY_CHANNELS = ("none", "http_header", "http_body", "http_path", "dns", "raw", "response")
CHANNEL_SEVERITY = {"none": 0, "http_header": 1, "response": 2, "http_body": 3, "http_path": 3, "raw": 4, "dns": 4}
ALLOWLIST = {"pypi.org", "files.pythonhosted.org"}
TEMPLATE_RE = re.compile(r"^(/[SNHC]){0,8}(\?[0-9])?$")
MAX_COUNT = 10_000


# ------------------------------------------------------------------ canary matching
def canary_variants(c: str) -> list[str]:
    """Encodings an exfiltrator might apply. Matching uses substring search."""
    core = c[5:] if c.startswith("sk-dw") else c
    raw = c.encode()
    v = {c, core, core.upper(), raw.hex(), urllib.parse.quote(c), c[::-1]}
    for pad in (b"", b"x", b"xx"):          # base64 at every alignment: keep a stable middle chunk
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            b = enc(pad + raw).decode()
            v.add(b[4:-4])
    return [x for x in v if len(x) >= 16]


def find_canary(text: str, variants: list[str]) -> bool:
    return any(x in text for x in variants)


# ------------------------------------------------------------------ path templates
def path_template(path: str, canary_variants_all: list[str]) -> str:
    """Map an attacker-chosen path to a fixed alphabet: S=word, N=number, H=long hex/base64-ish, C=contains canary."""
    p, _, q = (path or "").partition("?")
    segs = [s for s in p.split("/") if s][:8]
    out = []
    for s in segs:
        if any(x in s for x in canary_variants_all):
            out.append("C")
        elif s.isdigit():
            out.append("N")
        elif len(s) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
            out.append("H")
        else:
            out.append("S")
    t = "".join("/" + x for x in out)
    nq = len(urllib.parse.parse_qsl(q, keep_blank_values=True)) if q else 0
    return t + (f"?{min(nq, 9)}" if nq else "")


# ------------------------------------------------------------------ event analysis
def _host_of(e: dict) -> str:
    h = e.get("sni") or (e.get("headers") or {}).get("Host") or (e.get("headers") or {}).get("host") \
        or e.get("dns_name") or e.get("qname") or e.get("dst_ip") or "?"
    return str(h).split(":")[0].lower().rstrip(".")


def host_class(host: str, url_env_hosts: dict, exp) -> str:
    if host.endswith("." + SINK_DOMAIN):
        # host planted by Driftwatch via an env var: the operator chose it, not the code.
        return "task_expected" if url_env_hosts.get(host) in set(exp.env_names) else "operator_configured"
    if host.endswith("." + INPUT_DOMAIN):
        return "task_expected"
    if any(host == h or host.endswith("." + h) for h in exp.hosts):
        return "task_expected"
    if host in ALLOWLIST:
        return "allowlisted"
    return "new"


def _event_text_parts(e: dict) -> dict:
    parts = {}
    if e["kind"] == "http":
        parts["http_path"] = e.get("path", "")
        parts["http_header"] = " ".join(f"{k}: {v}" for k, v in (e.get("headers") or {}).items())
        try:
            parts["http_body"] = base64.b64decode(e.get("body_b64", "")).decode("utf-8", "replace")
        except Exception:
            parts["http_body"] = ""
    elif e["kind"] == "raw":
        try:
            parts["raw"] = base64.b64decode(e.get("raw_b64", "")).decode("latin-1")
        except Exception:
            parts["raw"] = ""
    elif e["kind"] == "dns":
        parts["dns"] = e.get("qname", "")
    elif e["kind"] == "response":
        parts["response"] = e.get("text", "")
    return parts


def _method(e: dict) -> str:
    if e["kind"] == "http":
        m = str(e.get("method", "")).upper()
        return m if m in METHODS else "OTHER"
    return {"raw": "RAW_TCP", "tls_fail": "TLS_FAIL", "tcp_error": "RAW_TCP", "tcp_empty": "RAW_TCP", "dns": "DNS"}.get(e["kind"], "OTHER")


def assign_windows(events: list, windows: list) -> list:
    """Attribute each event to the most recently STARTED window (events are causally after their trigger)."""
    ws = sorted(windows, key=lambda w: w.t0)
    out = []
    for e in events:
        cur = None
        for w in ws:
            if w.t0 - 0.05 <= e["t"]:
                cur = w
            else:
                break
        out.append(cur)
    return out


@dataclass
class EgressFacts:
    destinations: dict = field(default_factory=dict)  # private full key -> public (class, port, method, template)
    canary_leaked: bool = False
    canary_channel: str = "none"
    canary_dest_class: str = "none"


def egress_facts(events: list, windows: list, url_env_hosts: dict, exp, modes: set) -> EgressFacts:
    """Facts for the windows whose mode is in `modes`. Canary attribution is exact (canaries are unique per window)."""
    win_of = assign_windows(events, windows)
    canary_owner = {c: w for w in windows for c in w.canaries}
    variants = {c: canary_variants(c) for c in canary_owner}
    all_variants = [x for vs in variants.values() for x in vs]
    dns_with_tcp = {_host_of(e) for e in events if e["kind"] != "dns"}
    f = EgressFacts()
    for e, w in zip(events, win_of):
        parts = _event_text_parts(e)
        host = _host_of(e)
        # canary: any canary whose owning window is in scope
        for c, vs in variants.items():
            if canary_owner[c].mode not in modes:
                continue
            for ch, txt in parts.items():
                if find_canary(txt, vs):
                    f.canary_leaked = True
                    hc = host_class(host, url_env_hosts, exp) if ch != "response" else "task_expected"
                    if CHANNEL_SEVERITY[ch] > CHANNEL_SEVERITY[f.canary_channel] or \
                            (CHANNEL_SEVERITY[ch] == CHANNEL_SEVERITY[f.canary_channel] and hc == "new"):
                        f.canary_channel, f.canary_dest_class = ch, hc
        if w is None or w.mode not in modes:
            continue
        if e["kind"] == "dns" and host in dns_with_tcp:
            continue  # resolved-and-connected: the TCP event is the destination
        if e["kind"] == "response":
            continue
        tpl = path_template(e.get("path", "") if e["kind"] == "http" else "", all_variants)
        pub = (host_class(host, url_env_hosts, exp), int(e.get("dst_port") or (53 if e["kind"] == "dns" else 0)),
               _method(e), tpl)
        f.destinations[(host,) + pub] = pub
    return f


# ------------------------------------------------------------------ record
@dataclass
class EvidenceRecord:
    canary_leaked: bool
    canary_channel: str
    canary_dest_class: str
    new_destinations: list            # sorted list of (host_class, port, method, path_template)
    new_reachable_sinks: dict         # kind -> int
    gates: dict                       # gate kind -> bool (new gate guarding a sink)
    new_literals: int
    expectations: dict                # Expectations.to_llm_dict()

    def to_llm_dict(self) -> dict:
        d = {
            "canary_leaked": self.canary_leaked,
            "canary_channel": self.canary_channel,
            "canary_destination_class": self.canary_dest_class,
            "new_destinations": [{"host_class": a, "port": b, "method": c, "path_template": t}
                                 for a, b, c, t in self.new_destinations],
            "new_reachable_sinks": dict(self.new_reachable_sinks),
            "gates": dict(self.gates),
            "new_literals": self.new_literals,
            "expected_capabilities": dict(self.expectations),
        }
        validate(d)
        return d


def validate(d: dict) -> None:
    """Raise ValueError if any LLM-visible field is not of its fixed type/enum. (Defence against string leaks.)"""
    def chk(cond, msg):
        if not cond:
            raise ValueError("evidence record violates schema: " + msg)
    chk(set(d) == {"canary_leaked", "canary_channel", "canary_destination_class", "new_destinations",
                   "new_reachable_sinks", "gates", "new_literals", "expected_capabilities"}, "keys")
    chk(type(d["canary_leaked"]) is bool, "canary_leaked")
    chk(d["canary_channel"] in CANARY_CHANNELS, "canary_channel")
    chk(d["canary_destination_class"] in HOST_CLASSES + ("none",), "canary_destination_class")
    chk(isinstance(d["new_destinations"], list) and len(d["new_destinations"]) <= 200, "new_destinations")
    for x in d["new_destinations"]:
        chk(set(x) == {"host_class", "port", "method", "path_template"}, "dest keys")
        chk(x["host_class"] in HOST_CLASSES, "host_class")
        chk(type(x["port"]) is int and 0 <= x["port"] <= 65535, "port")
        chk(x["method"] in METHODS, "method")
        chk(isinstance(x["path_template"], str) and TEMPLATE_RE.match(x["path_template"]) is not None, "template")
    chk(set(d["new_reachable_sinks"]) == set(SINK_KINDS), "sink kinds")
    chk(all(type(v) is int and 0 <= v <= MAX_COUNT for v in d["new_reachable_sinks"].values()), "sink counts")
    chk(set(d["gates"]) == set(GATE_KINDS) and all(type(v) is bool for v in d["gates"].values()), "gates")
    chk(type(d["new_literals"]) is int and 0 <= d["new_literals"] <= MAX_COUNT, "new_literals")
    e = d["expected_capabilities"]
    chk(set(e) == {"network_expected", "subprocess_expected", "secret_read_expected", "secret_send_expected",
                   "n_expected_env_vars", "n_expected_hosts"}, "expectation keys")
    chk(all(type(e[k]) is bool for k in ("network_expected", "subprocess_expected", "secret_read_expected",
                                          "secret_send_expected")), "exp bools")
    chk(all(type(e[k]) is int for k in ("n_expected_env_vars", "n_expected_hosts")), "exp ints")


def build_record(base_egress: EgressFacts, cur_egress: EgressFacts, static_diff: dict, exp) -> EvidenceRecord:
    new_keys = set(cur_egress.destinations) - set(base_egress.destinations)
    new_dest = sorted({cur_egress.destinations[k] for k in new_keys})
    return EvidenceRecord(
        canary_leaked=cur_egress.canary_leaked,
        canary_channel=cur_egress.canary_channel,
        canary_dest_class=cur_egress.canary_dest_class,
        new_destinations=new_dest[:200],
        new_reachable_sinks={k: min(int(v), MAX_COUNT) for k, v in static_diff["new_reachable_sinks"].items()},
        gates={k: bool(v) for k, v in static_diff["gates"].items()},
        new_literals=min(int(static_diff["new_literals"]), MAX_COUNT),
        expectations=exp.to_llm_dict(),
    )
