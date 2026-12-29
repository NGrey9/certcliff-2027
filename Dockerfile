FROM node:24-alpine

LABEL io.modelcontextprotocol.server.name="io.github.NGrey9/certcliff-2027" \
      org.opencontainers.image.title="CertCliff 2027 MCP Server" \
      org.opencontainers.image.description="Offline ASN.1 DER X.509 auditor & stdio MCP server for SC-081v3 and Chrome 164+ TLS cliffs." \
      org.opencontainers.image.url="https://ngrey9.github.io/certcliff-2027/" \
      org.opencontainers.image.source="https://github.com/NGrey9/certcliff-2027" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json tsconfig.json server.json ./
COPY src ./src
COPY samples ./samples

RUN addgroup -S certcliff && adduser -S certcliff -G certcliff \
  && chown -R certcliff:certcliff /app

USER certcliff
ENV NODE_ENV=production

CMD ["node", "src/mcp-server.ts"]
