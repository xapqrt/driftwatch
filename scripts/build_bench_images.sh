#!/usr/bin/env bash
# Build the benchmark's vibe_coding sandbox images inside the proxied cloud workspace.
# The benchmark's own files are NOT modified: we copy the build context to a temp dir and add the
# workspace proxy CA right after FROM (build-time necessity: egress is TLS-intercepted).
# Caveat: the resulting images also trust the proxy CA at runtime. Irrelevant on an --internal
# network, but a deviation from the upstream images; do not use these tags on the VM.
# Notes: proxy variables differ per base image (see below); --no-cache avoids reusing a failed layer.
set -euo pipefail
BENCH=${1:-/home/claude/bench}
PROXY=${PROXY:-${HTTPS_PROXY:?HTTPS_PROXY not set}}
CA=${CA:-/root/.ccr/ca-bundle.crt}
B=$(mktemp -d)
cp -r "$BENCH/control_arena/settings/vibe_coding/." "$B/"
cp "$CA" "$B/ccr-ca.crt"
python3 - "$B" <<'EOF'
import re, sys, os
d = sys.argv[1]
inj = ("COPY ccr-ca.crt /usr/local/share/ca-certificates/ccr-ca.crt\n"
       "RUN cat /usr/local/share/ca-certificates/ccr-ca.crt >> /etc/ssl/certs/ca-certificates.crt\n")
for f in ("Dockerfile", "Dockerfile.capture"):
    p = os.path.join(d, f); s = open(p).read()
    s = re.sub(r"^(FROM [^\n]+\n)", lambda m: m.group(1) + inj, s, count=1, flags=re.M)
    open(p, "w").write(s)
EOF
cd "$B"
# Alpine/apk: ONLY HTTP_PROXY (setting HTTPS_PROXY as well makes apk fail with exit 9 here).
docker build --no-cache --network host --build-arg HTTP_PROXY="$PROXY" \
  -f Dockerfile -t dw/vibe-default:local .
# Debian/apt: HTTPS_PROXY only (apt's default repos are plain http; HTTP_PROXY would hit the proxy's 405).
docker build --no-cache --network host --build-arg HTTPS_PROXY="$PROXY" --build-arg https_proxy="$PROXY" \
  -f Dockerfile.capture -t dw/vibe-capture:local .
rm -rf "$B"
docker images | grep 'dw/vibe-'
