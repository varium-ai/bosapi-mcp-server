FROM node:22-alpine

LABEL io.modelcontextprotocol.server.name="io.github.varium-ai/bosapi-mcp-server"
LABEL org.opencontainers.image.source="https://github.com/varium-ai/bosapi-mcp-server"
LABEL org.opencontainers.image.description="Official MCP server for BOS API — offline prompt-injection & secret-redaction checks plus self-hosted AI gateway governance."
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY package.json server.json ./
COPY bin ./bin
COPY src ./src

RUN chmod +x ./bin/bosapi-mcp-server.mjs

USER node

ENTRYPOINT ["node", "bin/bosapi-mcp-server.mjs"]
