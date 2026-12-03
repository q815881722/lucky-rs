# ---------- 构建阶段 ----------
FROM rust:1-slim-bookworm AS builder

WORKDIR /src

# 说明：默认不加 target-cpu，保证镜像可跨机器运行。
# 想要极限性能可加：--build-arg RUSTFLAGS="-C target-cpu=native"
ARG RUSTFLAGS=""
ENV RUSTFLAGS=${RUSTFLAGS}

COPY Cargo.toml Cargo.lock build.sh ./
COPY src ./src
COPY web-dist ./web-dist

RUN chmod +x build.sh && ./build.sh --release

# ---------- 运行阶段 ----------
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tzdata \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/lucky-rs /usr/local/bin/lucky-rs

ENV TZ=Asia/Shanghai
WORKDIR /app/data
VOLUME ["/app/data"]

# 管理后台默认端口；业务端口（端口转发 / 反向代理 / Web 服务）按规则自行映射
EXPOSE 16601

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:16601/version || exit 1

ENTRYPOINT ["lucky-rs"]
CMD ["-c", "/app/data/lucky.conf"]
