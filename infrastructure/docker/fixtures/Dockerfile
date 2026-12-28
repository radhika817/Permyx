# Trusted fixture runtime image (Node.js 26 LTS target).
# Used exclusively for self-authored Permyx benchmark fixtures, never untrusted repos.
FROM node:26-alpine

WORKDIR /app

# Run as the built-in non-root 'node' user (UID 1000 / GID 1000).
RUN chown -R node:node /app
USER node

ENV NODE_ENV=production

# Fixture source and startup are mounted or copied by trusted fixture builds.
CMD ["node", "--version"]

