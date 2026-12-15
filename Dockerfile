# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend-builder

WORKDIR /app/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

FROM rust:1-trixie AS builder

WORKDIR /app

COPY backend/ ./backend/

RUN cargo build --release --locked --manifest-path backend/Cargo.toml --bin idwick \
    && strip /app/backend/target/release/idwick

FROM gcr.io/distroless/cc-debian13:nonroot AS runtime

LABEL org.opencontainers.image.title="idwick" \
      org.opencontainers.image.description="Self-hosted modular OIDC Identity Provider" \
      org.opencontainers.image.source="https://github.com/NvcLab/idwick" \
      org.opencontainers.image.licenses="MPL-2.0"

USER 10001:10001

COPY --from=builder --chown=10001:10001 /app/backend/target/release/idwick /usr/local/bin/idwick
COPY --from=frontend-builder --chown=10001:10001 /app/frontend/dist /usr/share/idwick/ui

EXPOSE 8080

STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/idwick"]
