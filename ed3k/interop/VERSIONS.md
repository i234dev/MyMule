# Interop inputs (CONTRACT Rule 8)

Looked up on 2026-12-10 against the registries. Every CI run records what it
used in the `versions-*.txt` files of the `report-openssl` and
`report-quinn` artifacts.

## Container images (pinned by digest, multi-arch index digests)

| Use | Tag | Digest |
|---|---|---|
| OpenSSL peer | `alpine:3.23` | `sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2` |
| quinn peer, build stage | `rust:1.99.1-bookworm` | `sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c` |
| quinn peer, run stage | `debian:bookworm-slim` | `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` |

## OpenSSL

The Dockerfile installs `openssl-dev=~3.5` and `openssl=~3.5` from Alpine 3.23 (a prefix match, so
the build keeps working when Alpine patches 3.5.x) and refuses to build unless `openssl version`
says 3.5 or later. The build in the
[manual run on b077cc4](https://github.com/i234dev/MyMule/actions/runs/48857024083)
used OpenSSL 3.5.10. The exact version of each run is in its
`versions-openssl.txt`.

APIs used (all present in the 3.5.0 headers, read from the `openssl-3.5.0` tag):
`SSL_CTX_set1_server_cert_type`, `SSL_CTX_set1_client_cert_type`,
`SSL_get_negotiated_server_cert_type`, `SSL_get_negotiated_client_cert_type`, `SSL_get0_peer_rpk`,
`X509_STORE_CTX_get0_rpk`, `SSL_get_negotiated_group`, `SSL_CTX_set1_client_sigalgs_list`.

## quinn / rustls (Cargo.lock committed, built with `--locked`)

Direct dependencies are pinned with `=` in `quinn/Cargo.toml`. Resolved (from `quinn/Cargo.lock`):

| Crate | Version |
|---|---|
| quinn | 0.11.12 |
| quinn-proto | 0.11.19 |
| quinn-udp | 0.5.16 |
| rustls | 0.23.48 |
| rustls-webpki | 0.103.17 |
| rustls-pki-types | 1.16.0 |
| aws-lc-rs | 1.19.0 |
| aws-lc-sys | 0.47.0 |
| tokio | 1.54.1 |
| ed25519-dalek | 2.2.0 |
| curve25519-dalek | 4.1.3 |
| blake3 | 1.8.9 (feature `pure`, no C) |

Crypto provider: aws-lc-rs (needs a C compiler: container only). Rust toolchain: 1.99.1 (from the
image; the host has cargo 1.99.1 too, used only for the type check described in README.md).
