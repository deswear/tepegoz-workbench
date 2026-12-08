FROM node:22-alpine

ENV NODE_ENV=production \
    PORT=4546 \
    TEPEGOZ_APP_MODE=all \
    ARGUS_HOST=0.0.0.0 \
    ARGUS_DATA_DIR=/app/data \
    TEPEGOZ_DATA_DIR=/app/data \
    ARGUS_AUTOPILOT=0 \
    ARGUS_NO_AUTOSTART=1 \
    ARGUS_DISABLE_SHORTCUT=1

WORKDIR /app

COPY package.json server.js ./
COPY src ./src
COPY eval ./eval
COPY scripts ./scripts

RUN mkdir -p /app/data && chown -R node:node /app

USER node

EXPOSE 4546

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 4546) + '/api/status').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.js"]
