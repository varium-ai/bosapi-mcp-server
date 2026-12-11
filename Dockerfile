FROM node:22-alpine

WORKDIR /app

COPY package.json ./
COPY bin ./bin
COPY src ./src

RUN chmod +x ./bin/bosapi-mcp-server.mjs

USER node

ENTRYPOINT ["node", "bin/bosapi-mcp-server.mjs"]
