# Valari PoC sandbox agent image. Build from repo root:
#   docker build -f deploy/sandbox/agent.Dockerfile -t valari-agent:latest .
# The runtime enforces read-only rootfs, user 10001, tmpfs /tmp /work
# /home/agent, cap-drop ALL, no-new-privileges and an internal network.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates curl jq python3 python3-requests \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --home-dir /home/agent --shell /bin/bash agent \
 && mkdir -p /work && chown 10001:10001 /work
USER 10001:10001
WORKDIR /work
CMD ["sleep", "infinity"]
