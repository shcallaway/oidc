# oven/bun:1.4.5 (pinned by digest; bump tag + digest together)
FROM oven/bun:1.5.0@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8 AS base
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production
COPY src ./src
COPY public ./public
COPY tsconfig.json ./
ENV NODE_ENV=production PORT=8080
EXPOSE 8080
USER bun
# Telemetry is imported first in src/server.ts (@shcallaway/mcp-kit/telemetry/register; no-op unless
# OTEL_EXPORTER_OTLP_ENDPOINT is set). Trace propagation stays off unless MCPKIT_OTEL_PROPAGATE_HOSTS lists hosts (mcp-kit's default is .railway.internal,.ts.net).
ENV MCPKIT_OTEL_PROPAGATE_HOSTS=""
# Export log metadata only by default.
ENV MCPKIT_OTEL_LOG_MODE=metadata
CMD ["bun", "src/server.ts"]
