# Multi-stage build for PMG MCP Server
FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build

FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS production

# Pull patched busybox (1.37.0-r35+) for CVE-2026-124747, CVE-2026-38753,
# CVE-2026-38755 and CVE-2025-60876; the node:22-alpine base still ships 1.37.0-r31
RUN apk upgrade --no-cache busybox busybox-binsh
RUN addgroup -g 1001 -S appuser && adduser -S appuser -u 1001 -G appuser
WORKDIR /app
COPY package*.json ./
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
RUN npm prune --omit=dev && npm cache clean --force
USER appuser
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
  CMD [ "$MCP_TRANSPORT" = "stdio" ] || wget --no-verbose --tries=1 --spider "http://localhost:${MCP_HTTP_PORT:-8080}/health" || exit 1
ENV NODE_ENV=production MCP_TRANSPORT=http MCP_HTTP_PORT=8080 MCP_HTTP_HOST=0.0.0.0 LOG_LEVEL=info AUTH_MODE=gateway
CMD ["node", "dist/index.js"]

LABEL maintainer="engineering@pmg-mcp"
LABEL description="MCP server for the Proxmox Mail Gateway REST API"
LABEL org.opencontainers.image.title="pmg-mcp"
LABEL org.opencontainers.image.description="Model Context Protocol server for Proxmox Mail Gateway"
LABEL org.opencontainers.image.vendor="Aaron Sachs"
LABEL io.modelcontextprotocol.server.name="io.github.WYRE-AI/pmg-mcp"
