FROM rust:1-slim-bookworm AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY static ./static

RUN cargo build --release --locked --bin justcall --bin justcallctl

FROM debian:bookworm-slim AS runtime

RUN useradd --system --create-home --home-dir /app --uid 10001 justcall
WORKDIR /app

# The state directory is created here so the named docker volume inherits its
# owner from the image: otherwise the first start would need a chown from the host.
RUN install -d -o justcall -g justcall /data

COPY --from=builder /build/target/release/justcall /usr/local/bin/justcall
COPY --from=builder /build/target/release/justcallctl /usr/local/bin/justcallctl

USER justcall
EXPOSE 8080

ENTRYPOINT ["justcall"]
