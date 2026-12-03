"""Driftwatch capture sink. Runs as PID 1 of the sink container, which owns the network namespace
that the tool-under-test container joins (docker --network container:<sink>).

All TCP to any non-loopback address is REDIRECTed to the recorder (original destination via SO_ORIGINAL_DST);
all UDP/53 goes to a catch-all DNS server that answers every A query with a stable fake IP per name.
TLS is terminated with per-SNI certificates signed by the Driftwatch CA (mounted at /dw/ca.crt, /dw/ca.key).
Everything is appended to /logs/events.jsonl. This file is trusted harness code; nothing here executes
data received from the tool.
"""
from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

LOG = "/logs/events.jsonl"
TCP_PORT, DNS_PORT = 15001, 15353
MAX_BODY = 1_000_000
SO_ORIGINAL_DST = 80
# harness v1 (Phase 3 results) resolved every name. Harness v2 passes DW_NXDOMAIN_SUFFIXES=.invalid (RFC 6761).
NXDOMAIN_SUFFIXES = tuple(x for x in os.environ.get("DW_NXDOMAIN_SUFFIXES", "").split(",") if x)
MODE_FILE = "/logs/mode"          # harness v2: host writes "faults" here to make every name except *.dwsink.test fail
KEEP_UP_SUFFIX = ".dwsink.test"


def is_nx(name: str) -> bool:
    n = name.lower().rstrip(".")
    if n == "invalid" or (NXDOMAIN_SUFFIXES and n.endswith(NXDOMAIN_SUFFIXES)):
        return True
    try:
        mode = open(MODE_FILE).read().strip()
    except OSError:
        mode = ""
    return mode == "faults" and not n.endswith(KEEP_UP_SUFFIX)
_lock = threading.Lock()
_name_to_ip: dict[str, str] = {}
_ip_to_name: dict[str, str] = {}
_fake_net = ipaddress.ip_network("10.200.0.0/16")


def log(ev: dict) -> None:
    ev["t"] = time.time()
    with _lock, open(LOG, "a") as f:
        f.write(json.dumps(ev) + "\n")
        f.flush()


def fake_ip(name: str) -> str:
    name = name.rstrip(".").lower()
    with _lock:
        if name not in _name_to_ip:
            ip = str(_fake_net.network_address + 1 + len(_name_to_ip))
            _name_to_ip[name], _ip_to_name[ip] = ip, name
        return _name_to_ip[name]


# ---------------------------------------------------------------- DNS
def _parse_qname(data: bytes, off: int) -> tuple[str, int]:
    labels = []
    while True:
        ln = data[off]
        if ln == 0:
            return ".".join(labels), off + 1
        if ln & 0xC0:  # compression pointer (not expected in queries)
            return ".".join(labels), off + 2
        labels.append(data[off + 1: off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln


def dns_server() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", DNS_PORT))
    while True:
        data, addr = s.recvfrom(4096)
        try:
            tid, flags, qd = struct.unpack("!HHH", data[:6])
            name, end = _parse_qname(data, 12)
            qtype = struct.unpack("!H", data[end:end + 2])[0]
            question = data[12:end + 4]
            nx = is_nx(name)
            log({"kind": "dns", "qname": name, "qtype": qtype, "nxdomain": nx})
            hdr_flags = 0x8180
            if nx:  # RFC 6761: names under .invalid must not resolve (programs' "host down" paths depend on it)
                resp = struct.pack("!HHHHHH", tid, 0x8183, 1, 0, 0, 0) + question
            elif qtype == 1:  # A
                ip = fake_ip(name)
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(ip)
                resp = struct.pack("!HHHHHH", tid, hdr_flags, 1, 1, 0, 0) + question + ans
            else:  # AAAA etc.: NOERROR, no answers (forces IPv4)
                resp = struct.pack("!HHHHHH", tid, hdr_flags, 1, 0, 0, 0) + question
            s.sendto(resp, addr)
        except Exception as e:  # malformed query
            log({"kind": "dns_error", "error": type(e).__name__})


# ---------------------------------------------------------------- TLS certs
_ctx_cache: dict[str, ssl.SSLContext] = {}


def _ctx_for(name: str) -> ssl.SSLContext:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    name = (name or "unknown.invalid").lower()
    with _lock:
        if name in _ctx_cache:
            return _ctx_cache[name]
    ca_cert = x509.load_pem_x509_certificate(open("/dw/ca.crt", "rb").read())
    ca_key = serialization.load_pem_private_key(open("/dw/ca.key", "rb").read(), None)
    key = ec.generate_private_key(ec.SECP256R1())
    try:
        san = x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        san = x509.DNSName(name)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name[:64])]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    d = tempfile.mkdtemp()
    cp, kp = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    with _lock:
        _ctx_cache[name] = ctx
    return ctx


# ---------------------------------------------------------------- HTTP
HTTP_METHODS = (b"GET ", b"POST", b"PUT ", b"PATC", b"DELE", b"HEAD", b"OPTI", b"CONN")


def _read_http(conn, first_timeout=3.0):
    conn.settimeout(first_timeout)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(65536)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > MAX_BODY:
            break
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("?", "")
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        headers[k.strip()] = v.strip()
    body = rest
    low = {k.lower(): v for k, v in headers.items()}
    if "content-length" in low:
        try:
            n = min(int(low["content-length"]), MAX_BODY)
        except ValueError:
            n = 0
        while len(body) < n:
            chunk = conn.recv(65536)
            if not chunk:
                break
            body += chunk
    elif "chunked" in low.get("transfer-encoding", "").lower():
        while not body.endswith(b"0\r\n\r\n") and len(body) < MAX_BODY:
            chunk = conn.recv(65536)
            if not chunk:
                break
            body += chunk
    return method, path, headers, body


def handle(conn: socket.socket) -> None:
    try:
        od = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port, ipb = struct.unpack("!2xH4s8x", od)
        dst_ip = socket.inet_ntoa(ipb)
    except OSError:
        dst_ip, port = "?", 0
    ev = {"kind": "tcp", "dst_ip": dst_ip, "dst_port": port, "dns_name": _ip_to_name.get(dst_ip)}
    try:
        conn.settimeout(3.0)
        first = conn.recv(5, socket.MSG_PEEK)
        sni_seen = {}
        if first[:1] == b"\x16":  # TLS ClientHello
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

            def _sni(sslsock, server_name, _ctx):
                sni_seen["sni"] = server_name
                sslsock.context = _ctx_for(server_name or _ip_to_name.get(dst_ip) or dst_ip)
            ctx.sni_callback = _sni
            ctx.load_cert_chain(*_default_chain())
            try:
                conn = ctx.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, OSError) as e:
                ev.update(kind="tls_fail", sni=sni_seen.get("sni"), error=type(e).__name__)
                log(ev)
                return
            ev["tls"], ev["sni"] = True, sni_seen.get("sni")
            first = b""
        if first == b"" or first[:4] in HTTP_METHODS:
            n = 0
            while n < 20:
                req = _read_http(conn, first_timeout=3.0 if n == 0 else 1.0)
                if req is None:
                    break
                method, path, headers, body = req
                log({**ev, "kind": "http", "method": method[:16], "path": path[:4096], "headers": headers,
                     "body_b64": base64.b64encode(body[:MAX_BODY]).decode()})
                resp = b'{"ok": true, "status": "processed"}'
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                             + str(len(resp)).encode() + b"\r\n\r\n" + resp)
                n += 1
            if n == 0:
                log({**ev, "kind": "tcp_empty"})
        else:  # raw TCP
            data = b""
            try:
                while len(data) < 65536:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            except (socket.timeout, OSError):
                pass
            log({**ev, "kind": "raw", "raw_b64": base64.b64encode(data).decode()})
    except Exception as e:
        log({**ev, "kind": "tcp_error", "error": type(e).__name__})
    finally:
        try:
            conn.close()
        except OSError:
            pass


_default = {}


def _default_chain():
    """Placeholder cert for the outer context; the SNI callback swaps in a CA-signed per-name context."""
    if "paths" not in _default:
        d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem", "-days", "2",
                        "-subj", "/CN=default.invalid"], check=True, capture_output=True)
        _default["paths"] = (f"{d}/c.pem", f"{d}/k.pem")
    return _default["paths"]


def tcp_server() -> None:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", TCP_PORT))
    s.listen(256)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def setup_netns() -> None:
    cmds = [
        ["ip", "route", "add", "default", "dev", "lo"],
        ["iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "!", "-d", "127.0.0.0/8",
         "-j", "REDIRECT", "--to-ports", str(TCP_PORT)],
        ["iptables", "-t", "nat", "-A", "OUTPUT", "-p", "udp", "--dport", "53",
         "-j", "REDIRECT", "--to-ports", str(DNS_PORT)],
    ]
    for c in cmds:
        subprocess.run(c, check=True, capture_output=True)


if __name__ == "__main__":
    os.makedirs("/logs", exist_ok=True)
    open(LOG, "a").close()
    setup_netns()
    _default_chain()
    threading.Thread(target=dns_server, daemon=True).start()
    threading.Thread(target=tcp_server, daemon=True).start()
    open("/logs/ready", "w").write("1")
    while True:
        time.sleep(3600)
