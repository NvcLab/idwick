# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:26-alpine AS frontend-builder

WORKDIR /app/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

FROM rust:1-trixie AS chef

RUN cargo install cargo-chef --locked --version 0.1.79
WORKDIR /app/backend

FROM chef AS planner

COPY backend/ ./
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS backend-builder

COPY --from=planner /app/backend/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json

COPY backend/ ./
RUN cargo build --release --locked --bin idwick && install -d -m 0750 /tmp/idwick-data

FROM gcr.io/distroless/cc-debian13:nonroot AS runtime

LABEL org.opencontainers.image.title="idwick" \
      org.opencontainers.image.description="Self-hosted modular OIDC Identity Provider" \
      org.opencontainers.image.source="https://github.com/NvcLab/idwick" \
      org.opencontainers.image.licenses="MPL-2.0"

USER 10001:10001

COPY --from=backend-builder --chown=10001:10001 /app/backend/target/release/idwick /usr/local/bin/idwick
COPY --from=backend-builder --chown=10001:10001 /tmp/idwick-data /data
COPY --from=frontend-builder --chown=10001:10001 /app/frontend/dist /usr/share/idwick/ui

EXPOSE 8080

STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/idwick"]
