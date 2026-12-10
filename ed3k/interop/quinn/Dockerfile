# Independent ed3k QUIC peer on quinn + rustls. Base image pinned by digest (VERSIONS.md).
# Build context: this directory (Cargo.lock is committed and enforced with --locked).
#   docker build -t ed3k-quinn ed3k/interop/quinn
FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /src/target/release/quinnpeer /usr/local/bin/quinnpeer
ENTRYPOINT ["/usr/local/bin/quinnpeer"]
