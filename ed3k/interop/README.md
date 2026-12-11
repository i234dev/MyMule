# ed3k interoperability peers

Two independent implementations of the ed3k transport profile (Protocol.md 4.1), used to test the
Go transport. They share no code with it (not even the node ID function) and are built only in
containers, never linked into Go code. Versions and image digests: `VERSIONS.md`.

| Peer | Directory | Stack | Modes |
|---|---|---|---|
| OpenSSL | `openssl/rpkpeer.c` | libssl >= 3.5, TLS 1.3 over TCP | `tls-server`, `tls-client` |
| quinn | `quinn/` | quinn 0.11 + rustls 0.23 (aws-lc-rs), QUIC v1 | `quic-server`, `quic-client` |
| Go | `goside/cmd/ed3k-peer` | `mymule/ed3k/transport` and its TLS profile (crypto/tls fork) | all four |

Profile every peer applies: TLS 1.3 only; ALPN `ed3k/1`; no SNI; key exchange X25519 only;
signature algorithm Ed25519 only (no `signature_algorithms_cert`); RFC 7250 raw public keys in
BOTH directions (server and client certificate types = RawPublicKey only, no X.509), mutual
authentication mandatory; no tickets, no resumption.

## CLI contract (all three peers)

```
ed3k-peer -mode {tls-server|tls-client|quic-server|quic-client} -addr HOST:PORT -key SEEDFILE
          [-expect-pub HEX64] -report JSON_PATH
```

- `-key`: file with the 32-byte Ed25519 seed, either 32 raw bytes or 64 hex characters (trailing
  whitespace ignored).
- `-expect-pub`: the peer's expected 32-byte public key, hex. Required for clients (a client
  dials someone it knows); optional for servers. A mismatch must abort the handshake inside TLS
  (`bad_certificate`) BEFORE the client sends its own key (Protocol.md 4.1, CONTRACT Rule 4).
- Servers bind `-addr`, print a line starting with `listening` on stdout once bound, serve ONE
  connection and exit. Clients make one connection and exit. The exit status is 0 iff `ok`.
- After the handshake both sides stay up a few seconds waiting for the peer to close or abort
  (a TLS 1.3 client finishes before the server has judged its key); an abort after the handshake
  is a failure.
- The OpenSSL and quinn peers additionally accept `-neg MODE` (negative modes below). The Go peer
  does not need to.

### Report (JSON, written on success and on failure)

```
{ "ok": bool, "error": "", "alpn": "ed3k/1", "curve": "X25519", "peer_pub": "<64 hex>",
  "peer_node_id": "<32 hex>", "cert_type_server": "rpk", "cert_type_client": "rpk",
  "version": "TLSv1.3" }
```

`ok` is true only if every check passed: TLS 1.3; negotiated server AND client certificate types
are raw public key; the peer's raw key is a valid Ed25519 key (and equals `-expect-pub` if given);
ALPN is `ed3k/1`; group is X25519; no X.509 certificate was received. "The handshake finished" is
never enough (CONTRACT Rule 3). On failure `error` says why and fields that were never learned
are empty strings. `peer_pub` is empty when the peer's key was never received (the case the
wrong-key test relies on). `peer_node_id` = BLAKE3 `derive_key("ed3k v1 node id", pub)[0..16)`,
hex. Values the run script compares: `cert_type_*` is `rpk` (case-insensitive; `RawPublicKey` also
accepted), `curve` is `X25519` (case-insensitive), `version` contains `1.3`.

Extra fields from the C and Rust peers (`peer`, `role`, `neg`, `handshake_complete`, library
versions, `inferred`) are informational.

Proof of possession is CertificateVerify, checked inside libssl and, for quinn, by the verifier in
`main.rs` (`verify_strict` on Ed25519). A peer that presents someone else's key without the private
key cannot be produced with these programs; that case belongs to Go unit tests.

What is inferred, not read: rustls exposes neither the negotiated certificate types nor the
negotiated group after the handshake, so quinnpeer reports `rpk`/`rpk`/`X25519` from its
configuration (RPK-only resolver and verifier, X25519-only provider) and after checking that the
peer's certificate is a bare 44-byte Ed25519 SubjectPublicKeyInfo. The report lists them under
`inferred`. The OpenSSL peer reads all of them from libssl.

## Negative modes and cases

`run-case.sh CASE`, CASE = `SERVER-CLIENT[-NEG]`, exactly one side is Go.

| NEG | What happens | Asserted |
|---|---|---|
| (none) | positive run | all positive checks on both reports; each side saw the other's RFC 8032 key and spec node ID (`cf617f44...`, `017da93e...`) |
| `wrongkey` | the dialler expects a key that is not the server's | both reports `ok=false` with an error; the server's `peer_pub` is empty (the dialler aborted before revealing its key) |
| `x509` | non-Go peer offers/accepts X.509 certificate types only (`-neg x509`) | both `ok=false`: Go must refuse to talk X.509 |
| `nokey` | non-Go client loads no key (`-neg no-client-key`): empty client Certificate | both `ok=false` (`NO_KEY` or `certificate_required`) |
| `extrasigalgs` | non-Go peer offers Ed25519 plus ECDSA-P256 and RSA-PSS | observed only: Protocol.md does not say whether a server must reject extra offered schemes. Open question for the spec; the run prints both outcomes |

`-neg default-groups` (OpenSSL only) keeps the library default group list (X25519MLKEM768 key
share first) to see how the Go side copes with the hybrid ClientHello; not in the CI matrix.

Cases in CI: `go-openssl openssl-go go-quinn quinn-go` (SERVER-CLIENT), the negative ones listed
in `.github/workflows/ed3k-interop.yml`. Test keys are the public RFC 8032 test vectors 1 (Go side)
and 2 (other peer).

## Running

CI: Actions tab, workflow "ed3k interop", Run workflow on the `ed3k` branch
(manual only, CONTRACT Rule 6). Each runner builds the Go peer and one
independent peer locally. The `report-openssl` and `report-quinn` artifacts
contain case reports, logs and recorded versions.

Locally with Docker:

```
docker build -t ed3k-openssl ed3k/interop/openssl
docker build -t ed3k-quinn   ed3k/interop/quinn
(cd ed3k && CGO_ENABLED=0 go build -o ../bin/ed3k-peer ./interop/goside/cmd/ed3k-peer)
GO_PEER=$PWD/bin/ed3k-peer ed3k/interop/run-case.sh go-openssl      # needs bash, jq, docker
```

By hand, an OpenSSL client against a Go server:

```
bin/ed3k-peer -mode tls-server -addr 127.0.0.1:4662 -key go.seed -report go.json &
docker run --rm --network host -v $PWD:/w ed3k-openssl -mode tls-client -addr 127.0.0.1:4662 \
  -key /w/peer.seed -expect-pub <go public key> -report /w/openssl.json
```

## Status of this code (see the commit messages and the final report)

Written without a C compiler, Docker or the OpenSSL 3.5 library on the machine. Not executed:
`rpkpeer.c` (never compiled; API names checked against the 3.5.0 headers, and its BLAKE3 was
checked by a Python transcription against the spec vector `cf617f44...`), the container builds,
`run-case.sh` end to end, the workflow. Done: `cargo check --locked` of the quinn crate passes
(type check only, with `CC=true AR=true` so aws-lc-sys's build script does not need a compiler;
nothing was linked or run).
