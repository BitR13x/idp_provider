FROM oven/bun:1 AS base
WORKDIR /app

FROM base AS install
RUN mkdir -p /temp/dev
COPY package.json bun.lock /temp/dev/
RUN cd /temp/dev && bun install --frozen-lockfile

RUN mkdir -p /temp/prod
COPY package.json bun.lock /temp/prod/
RUN cd /temp/prod && bun install --frozen-lockfile --production

FROM base AS prerelease
COPY --from=install /temp/dev/node_modules node_modules
COPY . .
ENV NODE_ENV=test
ENV OIDC_KEYS_EPHEMERAL=true
RUN bun test

FROM base AS release
COPY --from=install /temp/prod/node_modules node_modules
COPY --from=prerelease /app/src src
COPY --from=prerelease /app/public public
COPY --from=prerelease /app/package.json .
COPY --from=prerelease /app/tsconfig.json .

RUN mkdir -p /data/keys && chown -R bun:bun /data

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=5000 \
    SQLITE_PATH=/data/idp.sqlite \
    OIDC_KEY_DIR=/data/keys

USER bun
EXPOSE 5000/tcp
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD bun -e "fetch('http://127.0.0.1:5000/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT [ "bun", "run", "src/index.ts" ]
