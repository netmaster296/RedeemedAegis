# Multi-stage lean production image for RedeemedAegis (aegis-pop + aegis-origin + aegis-ctl)
FROM rust:1.86-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --bins

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/aegis-pop /usr/local/bin/aegis-pop
COPY --from=builder /src/target/release/aegis-origin /usr/local/bin/aegis-origin
COPY --from=builder /src/target/release/aegis-cluster /usr/local/bin/aegis-cluster
COPY --from=builder /src/target/release/aegis-ctl /usr/local/bin/aegis-ctl
EXPOSE 80/tcp 443/tcp 7443/udp 5353/udp 5353/tcp
ENTRYPOINT ["/usr/local/bin/aegis-pop"]
CMD ["--config", "/etc/redeemedaegis/aegis-pop.toml"]
