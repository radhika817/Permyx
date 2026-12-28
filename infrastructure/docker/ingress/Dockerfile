# Trusted, minimal reverse-proxy ingress for Permyx local fixtures.
# Pinned base image; runs as non-root with read-only filesystem support.
FROM node:24-alpine3.21

WORKDIR /app
COPY server.mjs /app/server.mjs
RUN chmod 0444 /app/server.mjs

USER node
ENV NODE_ENV=production

CMD ["node", "/app/server.mjs"]

