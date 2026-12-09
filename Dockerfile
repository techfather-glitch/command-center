# Keep the immutable multi-arch base current through Dependabot.
FROM node:24.20.0-alpine3.23@sha256:0388af2af070cd4736a1567cfed02469ba117848845b4165d87a333edb53d2ca

WORKDIR /app
COPY server.js app.html package.json ./
COPY assets ./assets

ENV DATA_DIR=/app/data PORT=8888 NODE_ENV=production
RUN mkdir /app/data && chown node:node /app/data && chmod 0700 /app/data
USER node

EXPOSE 8888
HEALTHCHECK --interval=30s --timeout=4s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT}/api/meta >/dev/null 2>&1 || exit 1
CMD ["node", "server.js"]
