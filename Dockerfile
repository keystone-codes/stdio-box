# ghcr.io/astral-sh/uv:python3.12-bookworm-slim (uv 0.9.30)
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim@sha256:e5b65587bce7de595f299855d7385fe7fca39b8a74baa261ba1b7147afa78e58 AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0

WORKDIR /opt/stdio-box

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
COPY schemas ./schemas

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

RUN uv sync --frozen --no-dev --no-editable

# ghcr.io/astral-sh/uv:0.13.1 — distroless image, binary at /uv
FROM ghcr.io/astral-sh/uv:0.13.1@sha256:4a1f3666816dafadd20ceb71eac9a7d56d7ef30279f7d64048519ab901ada336 AS uv

# node:22-bookworm-slim
FROM node:22-bookworm-slim@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d AS node

# The bundled npm (10.9.9) carries vulnerable copies of pacote, sigstore,
# picomatch, brace-expansion, and ip-address. Pin a newer npm release that
# updates its own dependency tree to fixed versions. 12.2.1 still vendors a
# vulnerable undici (CVE-2026-109383/109869/87018, fixed in 6.29.1); swap in
# the patched release until an npm release bundles it.
RUN npm install -g npm@12.2.3 \
    && cd /tmp \
    && npm pack undici@6.29.1 \
    && rm -rf /usr/local/lib/node_modules/npm/node_modules/undici \
    && tar -xzf undici-6.29.1.tgz -C /tmp \
    && mv /tmp/package /usr/local/lib/node_modules/npm/node_modules/undici \
    && rm -f /tmp/undici-6.29.1.tgz \
    && npm pack tar@8.0.2 \
    && for dir in $(find /usr/local/lib/node_modules/npm -path '*/node_modules/tar/package.json' -printf '%h\n'); do \
         rm -rf "$dir" \
         && mkdir -p "$dir" \
         && tar -xzf /tmp/tar-8.0.2.tgz --strip-components=1 -C "$dir"; \
       done \
    && rm -f /tmp/tar-8.0.2.tgz

# python:3.12-slim-bookworm
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

RUN apt-get update \
    && apt-get install -y --no-install-recommends tini curl \
    && apt-get install -y --only-upgrade apt libssl3 openssl \
        libpam-modules libpam-modules-bin libpam0g libpam-runtime libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 box \
    && useradd --uid 10001 --gid 10001 \
        --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin box \
    && groupadd --gid 10002 box-install \
    && useradd --uid 10002 --gid 10002 \
        --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin box-install \
    && install -d -o 10001 -g 10001 -m 0700 /data \
    && install -d -o 10002 -g 10002 -m 0755 /cache \
    && install -d -o root -g root -m 0711 /tmp/box \
    && mkdir -p /licenses/python /licenses/node /licenses/uv \
    && cp /usr/local/lib/python3.12/LICENSE.txt /licenses/python/LICENSE.txt

COPY --from=uv /uv /usr/local/bin/uv
COPY --from=uv /uvx /usr/local/bin/uvx
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
# npm and npx are relative symlinks. Copying them as files breaks require().
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
COPY --from=node /usr/local/LICENSE /licenses/node/LICENSE
# The distroless uv image ships the binary only. Apache-2.0 is the text in the
# uv builder image. uv is also MIT; that file is not in either uv image.
COPY --from=builder /usr/share/common-licenses/Apache-2.0 /licenses/uv/Apache-2.0

COPY --from=builder /opt/stdio-box/.venv /opt/stdio-box/.venv
COPY schemas /opt/stdio-box/schemas
COPY packages/ /opt/box/packages/

ENV PATH="/opt/stdio-box/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1

EXPOSE 8081

HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8081/healthz"]

LABEL org.opencontainers.image.licenses="Apache-2.0"

ENTRYPOINT ["/usr/bin/tini", "--", "stdio-box", "launch"]
