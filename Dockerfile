# PolyZing image: a release build, then a distroless runtime that runs as UID 65532.
#
# Every base image is pinned by digest. To update one, look up the new digest with
# `docker buildx imagetools inspect <image:tag>` and change the tag and digest together.

# The toolchain version matches rust-toolchain.toml (1.100.0).
FROM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS build
# The pinned toolchain is already in this image; naming it here stops rustup from fetching the
# rustfmt and clippy components that rust-toolchain.toml lists, which a release build never uses.
ENV RUSTUP_TOOLCHAIN=1.100.0
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p polyzing --bin polyzing
# /data is made here because the runtime image has no shell. Mode 0700: the master key and the
# setup token live under it.
RUN mkdir -m 0700 /data

# A static busybox, used only as df: the backup free-space check runs `df -P -k` and distroless
# has no df. busybox picks the applet from the name it is run as.
FROM busybox:1.37.0-musl@sha256:f6a95d611e0a8780fabdb2aec43e31275b2720dfefa3e41b16835bfc42454478 AS df

# distroless/cc: glibc, libgcc and /etc/ssl/certs (the CA bundle for outbound TLS), no shell.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2
COPY --from=build /src/target/release/polyzing /usr/local/bin/polyzing
COPY --from=df /bin/busybox /usr/bin/df
COPY --from=build --chown=65532:65532 /data /data

# MALLOC_ARENA_MAX=2 caps glibc's malloc arenas: under load RSS falls from about 700 MB to about
# 135 MB (docs/perf.md, note 6). distroless/cc is glibc, so it applies here.
ENV POLYZING_BIND=0.0.0.0:18080 \
    POLYZING_DATA_DIR=/data \
    MALLOC_ARENA_MAX=2
USER 65532:65532
VOLUME /data
EXPOSE 18080
# distroless has no curl; the binary checks itself (a loopback GET of /healthz, 2 s timeout).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/polyzing", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/polyzing"]
CMD ["serve"]
