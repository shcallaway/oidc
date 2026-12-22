# oven/bun:1.4.5 (pinned by digest; bump tag + digest together)
FROM oven/bun:1.4.5@sha256:3aa040e5445efa09d75bb428a64ba50db13e2b3ac9b6b0c7f145615f62b2ee18 AS base
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production
COPY src ./src
COPY public ./public
COPY tsconfig.json ./
ENV NODE_ENV=production PORT=8080
EXPOSE 8080
USER bun
# Telemetry preload (from the installed @shcallaway/mcp-kit; no-op unless OTEL_EXPORTER_OTLP_ENDPOINT is set).
# Kept below every install/build step: BUN_OPTIONS/NODE_OPTIONS apply to them too.
# Trace propagation stays off unless MCPKIT_OTEL_PROPAGATE_HOSTS lists hosts (mcp-kit's default is .railway.internal,.ts.net).
ENV MCPKIT_OTEL_PROPAGATE_HOSTS=""
# Export log metadata only by default.
ENV MCPKIT_OTEL_LOG_MODE=metadata
ENV BUN_OPTIONS="--preload /app/node_modules/@shcallaway/mcp-kit/dist/standalone/mcp-kit-telemetry.mjs"
CMD ["bun", "src/server.ts"]
