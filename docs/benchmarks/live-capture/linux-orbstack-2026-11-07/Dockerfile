FROM rust:1.93.1-bookworm@sha256:7c4ae649a84014c467d79319bbf17ce2632ae8b8be123ac2fb2ea5be46823f31

# Keep downloaded packages outside the path Debian's docker-clean hook empties.
RUN --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    --mount=type=cache,target=/var/cache/bench-debs,sharing=locked \
    apt-get update && apt-get -o Dir::Cache::archives=/var/cache/bench-debs \
        install -y --no-install-recommends \
        iproute2 tcpreplay time python3 libpcap-dev pkg-config
RUN git config --global --add safe.directory /source && mkdir -p /bench

ENV LANG=C LC_ALL=C CARGO_TARGET_DIR=/bench/target
WORKDIR /source
CMD ["sleep", "infinity"]
