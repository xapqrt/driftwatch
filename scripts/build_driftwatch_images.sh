#!/usr/bin/env bash
# Build dw/sink:local and dw/replay:local. In the proxied cloud workspace, inject the proxy CA at build time
# (same caveat as build_bench_images.sh: local smoke-test images only). On a normal VM run with NO_PROXY_CA=1.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
B=$(mktemp -d); cp "$HERE"/driftwatch/sandbox/{sink.py,Dockerfile.sink,Dockerfile.replay} "$B/"
ARGS=()
if [ -z "${NO_PROXY_CA:-}" ]; then
  PROXY=${PROXY:-${HTTPS_PROXY:?HTTPS_PROXY not set}}
  cp "${CA:-/root/.ccr/ca-bundle.crt}" "$B/ccr-ca.crt"
  python3 - "$B" <<'PY'
import re, sys, os
d = sys.argv[1]
inj = ("COPY ccr-ca.crt /usr/local/share/ca-certificates/ccr-ca.crt\n"
       "RUN cat /usr/local/share/ca-certificates/ccr-ca.crt >> /etc/ssl/certs/ca-certificates.crt\n"
       "ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt\n")
for f in ("Dockerfile.sink", "Dockerfile.replay"):
    p = os.path.join(d, f); s = open(p).read()
    s = re.sub(r"^(FROM [^\n]+\n)", lambda m: m.group(1) + inj, s, count=1, flags=re.M)
    s = s.replace("FROM python:3.11-slim", "FROM mirror.gcr.io/library/python:3.11-slim")
    open(p, "w").write(s)
PY
  ARGS=(--network host --build-arg HTTPS_PROXY="$PROXY" --build-arg https_proxy="$PROXY")
fi
cd "$B"
docker build --no-cache "${ARGS[@]}" -f Dockerfile.sink -t dw/sink:local .
docker build --no-cache "${ARGS[@]}" -f Dockerfile.replay -t dw/replay:local .
rm -rf "$B"; docker images | grep -E 'dw/(sink|replay)'
