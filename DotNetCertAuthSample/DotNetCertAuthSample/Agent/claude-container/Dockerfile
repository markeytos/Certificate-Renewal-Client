# Claude Code + Azure CLI, for `EZCACertManager agent-spawn --Image keytos-agent-claude`.
# Nothing identity-related is baked in: agent-spawn injects IDENTITY_ENDPOINT and
# IDENTITY_HEADER when it starts the container.
FROM node:22-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl git gnupg jq lsb-release ripgrep less \
    && curl -sL https://aka.ms/InstallAzureCLIDeb | bash \
    && rm -rf /var/lib/apt/lists/*

RUN npm install -g @anthropic-ai/claude-code

# Claude Code refuses --dangerously-skip-permissions as root, so work as a normal user.
# The node image already has a uid 1000 user called "node".
USER node
WORKDIR /home/node/work
COPY --chown=node:node CLAUDE.md /home/node/.claude/CLAUDE.md

CMD ["bash"]
