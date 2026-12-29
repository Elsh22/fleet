# Lane image: git, sh, curl, Node, and the agent CLIs at the versions the adapters were tested on.
# Build: docker build -f docker/lane.Dockerfile -t fleet-lane:1 .
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates curl python3 python3-pip \
    && rm -rf /var/lib/apt/lists/*
# Keep in step with fleet/adapters/versions.py; `python3 -m fleet.doctor` warns on drift.
RUN npm install -g --no-audit --no-fund \
      @anthropic-ai/claude-code@2.1.353 @openai/codex@0.179.0 @google/gemini-cli@0.74.1 \
    && npm cache clean --force
RUN useradd -u 10001 -m -d /home/fleet fleet
USER 10001:10001
ENV DISABLE_AUTOUPDATER=1 CI=1
WORKDIR /work
