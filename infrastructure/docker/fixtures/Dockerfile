# Trusted fixture runtime image (Node.js 24 LTS locally; Node.js 26 LTS target).
# Used exclusively for self-authored Permyx benchmark fixtures, never untrusted repos.
FROM node:24-alpine3.21

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund

COPY app.mjs ./

# Run as the built-in non-root 'node' user (UID 1000 / GID 1000).
RUN chown -R node:node /app
USER node

ENV NODE_ENV=production

CMD ["node", "app.mjs"]
