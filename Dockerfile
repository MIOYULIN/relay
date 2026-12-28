FROM debian:bookworm-slim AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc make libc6-dev libsqlite3-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Makefile ./
COPY src/ ./src/
RUN make relayd

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends libsqlite3-0 libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --user-group --home-dir /data --no-create-home --shell /usr/sbin/nologin relay \
    && install -d -m 0700 -o relay -g relay /data
COPY --from=builder /build/relayd /usr/local/bin/relayd
ENV PORT=3000 DATABASE_PATH=/data/relay.sqlite
WORKDIR /data
USER relay
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/bin/bash", "-ec", "host=${BIND_ADDR:-127.0.0.1}; case $host in 0.0.0.0) host=127.0.0.1;; ::) host=::1;; esac; exec 3<>/dev/tcp/$host/$PORT; printf 'GET /healthz HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3; read -r proto status rest <&3; [[ $proto == HTTP/1.1 && $status == 200 ]]" ]
ENTRYPOINT ["/usr/local/bin/relayd"]
