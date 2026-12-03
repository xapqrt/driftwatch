#!/usr/bin/env bash
# Start a Docker daemon in the cloud workspace (no systemd). Idempotent.
# Docker Hub rate-limits anonymous pulls from shared egress IPs, so default to Google's mirror.
set -euo pipefail
mkdir -p /etc/docker
if [ ! -f /etc/docker/daemon.json ]; then
  echo '{"registry-mirrors": ["https://mirror.gcr.io"]}' > /etc/docker/daemon.json
fi
if docker info >/dev/null 2>&1; then echo "docker already running"; exit 0; fi
nohup dockerd > /tmp/dockerd.log 2>&1 &
for i in $(seq 1 30); do
  docker info >/dev/null 2>&1 && { echo "docker up"; exit 0; }
  sleep 1
done
echo "dockerd failed to start; see /tmp/dockerd.log" >&2; exit 1
