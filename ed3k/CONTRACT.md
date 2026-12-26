# ed3k module: working contract (phases 0–3)

Read this whole file before touching anything in `ed3k/`. It is the agreement every contributor
(human or agent) follows. The approved plan is http://192.168.1.110/apks/ed3k-propuesta-v3.txt;
its corrections, approved on 2026-12-11, are summarised in "Rules" below.

## What this is

ed3k (spec: https://github.com/ed3k-protocol/ed3k-spec, commit in `UPSTREAM.lock`) is being added
to MyMule. Phases 0 and 1 build only the transport foundation: QUIC v1 + TLS 1.3 with RFC 7250
raw Ed25519 public keys, conforming to Protocol.md §4.1. The repository owner has approved
phase 2 as proposed in the phase 0 and 1 closeout report: the datagram binding and connection budget
of Protocol.md §§4.3–4.6. The owner has also approved phase 3, covering message
framing, Hello, protobuf and zstd in Protocol.md §5 on the admitted connections.
The owner has approved implementing all remaining phases before the next
independent review. The embargo on publishing ed3k binaries stays in force.

## Isolation (hard rule)

- `ed3k/` is its own Go module, `mymule/ed3k` (own `go.mod`). MyMule's root module
  (`/go.mod`, module `mymule`) must not import it, and its `go.mod`/`go.sum` must not change.
  `go test ./...` at the repository root does not enter `ed3k/` (nested module).
- Nothing in the root module changes on this branch, except files that the plan explicitly
  names (none in phases 0-1).
- 100% Go, `CGO_ENABLED=0` for everything under `ed3k/` that is Go. Interop peers written in C or
  Rust live in `ed3k/interop/` and are built only in containers, never linked into Go code.

## Layout

```
ed3k/
  go.mod, go.sum          module mymule/ed3k
  UPSTREAM.lock           exact upstream inputs (versions, commits, h1 sums, licenses)
  CONTRACT.md             this file
  testdata/               full specification vectors (vectors-v1.md) and the original excerpt
  tools/upstream-sync/    the generator (Go, stdlib only)
  third_party/
    README.md             provenance, licenses, how to regenerate
    shim/<name>/          HAND-WRITTEN replacements for GOROOT-private packages
    patches/tls/NNNN-*.patch    patch series on the generated crypto/tls tree
    patches/quic/NNNN-*.patch   patch series on the generated quic-go tree
    gen/                  GENERATED, never edited by hand
      tls/                crypto/tls of Go (package tls)
      tlsdeps/tls13/      crypto/internal/fips140/tls13
      tlsdeps/tls12/      crypto/internal/fips140/tls12
      tlsdeps/byteorder/  internal/byteorder
      tlsdeps/fipsbyteorder/  crypto/internal/fips140deps/byteorder
      quic/               quic-go (package quic), minus excluded_dirs
  identity/               phase 1: node key, node ID (§6.1), strict Ed25519 (§4.1/§10.7)
  transport/              QUIC+RPK transport and connection admission
  internal/obfs/          phase 2: UDP datagram binding per §§4.3–4.5
  proto/                  pinned protobuf schema and generated Go messages
  protocol/               phase 3: framing, zstd, Hello and request/answer
  interop/                independent peers (OpenSSL libssl harness, quinn/rustls harness)
```

Import paths: `mymule/ed3k/third_party/gen/tls`, `mymule/ed3k/third_party/gen/quic`,
`mymule/ed3k/third_party/shim/<name>`, etc.

## The generator (`tools/upstream-sync`)

`go run ./tools/upstream-sync [-o DIR] [-check] [-no-patches]` from `ed3k/`:

1. Reads `UPSTREAM.lock`. Downloads with `go mod download -json <module>@<version>` (for Go:
   `golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64`, whose `src/` holds the Go sources) and
   refuses to continue unless the reported `Sum` equals the lock's `h1`.
2. Copies the sources listed in the lock into `gen/` (default output `third_party/gen`, or `-o`).
   For crypto/tls: all `*.go` (tests included) and `testdata/`; not `fipsonly/`, not
   `internal/fips140tls/` (shimmed). For quic-go: everything except `excluded_dirs`, `*.md` other
   than LICENSE, and non-Go tooling files.
3. Rewrites imports with go/parser (import specs only, never other text), always giving the
   rewritten import an explicit name equal to the original package name, so code keeps compiling
   without edits. Map (extend only with a reason in third_party/README.md):
   - `crypto/internal/boring` → `shim/boring`
   - `crypto/internal/fips140/aes` → `shim/fipsaes`  (name `aes` or the original alias)
   - `crypto/internal/fips140/aes/gcm` → `shim/fipsgcm` (name `gcm`)
   - `crypto/internal/fips140/tls12` → `gen/tlsdeps/tls12`
   - `crypto/internal/fips140/tls13` → `gen/tlsdeps/tls13`
   - `crypto/internal/fips140/hkdf` → `shim/hkdf`
   - `crypto/internal/fips140/hmac` → `shim/hmac`
   - `crypto/internal/fips140/sha256` → `shim/sha256`, `.../sha512` → `shim/sha512`
   - `crypto/internal/fips140` → `shim/fips140`
   - `crypto/internal/fips140deps/byteorder` → `gen/tlsdeps/fipsbyteorder`
   - `crypto/tls/internal/fips140tls` → `shim/fips140tls`
   - `internal/byteorder` → `gen/tlsdeps/byteorder`
   - `internal/cpu` → `shim/cpu`
   - `internal/godebug` → `shim/godebug`
   - test-only: `internal/testenv` → `shim/testenv`, `crypto/internal/cryptotest` →
     `shim/cryptotest`, `crypto/internal/rand` → `shim/rand` (only what the tests need)
   - quic-go: `github.com/quic-go/quic-go[/...]` → `mymule/ed3k/third_party/gen/quic[/...]`,
     `crypto/tls` → `mymule/ed3k/third_party/gen/tls` (name `tls`)
4. Applies `patches/tls/*.patch` then `patches/quic/*.patch` in name order with
   `patch -p1 --forward --no-backup-if-mismatch -d <gen root>`; any failure or fuzz stops the
   tool with an error (CI must stop on conflicts).
5. Runs go/format on every generated `.go` file and writes `gen/GENERATED` (lock digest + tool
   version) so a stale tree is detectable.
6. `-check` regenerates into a temp dir and compares byte for byte with the committed
   `third_party/gen`; exit status 1 and a list of differences if they differ.
7. `-no-patches` stops after step 3 (pristine rewritten tree), to author new patches with
   `diff -ruN pristine edited > patches/<area>/NNNN-name.patch` (paths `a/tls/...`, `b/tls/...`
   relative to `gen/`).

## Patch series (each patch small, one purpose, header comment explaining why)

Phase 0 (fork functionally identical to upstream):
- TLS-001 `patches/tls/0001-std-aead.patch` and similar: only what the shims cannot absorb
  (e.g. `aes.(*fipsaes.Block)` type assertions → stdlib `cipher.Block`). Behaviour identical to
  upstream in non-FIPS mode (verified: Go's TLS13/QUIC nonce-order checks are FIPS-gated).
- TLS-006 `patches/tls/0006-quic-exports.patch`: export, as ordinary functions/variables in a new
  file of the tls package, what quic-go reaches by `go:linkname` (`cipherSuitesTLS13`,
  `defaultCipherSuitesTLS13`, `defaultCipherSuitesTLS13NoAES`, `aeadAESGCMTLS13`).
- QUIC-001 `patches/quic/0001-use-tls-exports.patch`: replace quic-go's `go:linkname` pulls in
  `internal/qtls/cipher_suite.go` and `internal/handshake/cipher_suite_fips140.go` with the
  TLS-006 exports. No other quic-go change in phase 0.

Added during phase 0 (accepted 2026-12-11):
- TLS-007 `patches/tls/0007-quic-test-exports.patch`: `QUICNextTrafficSecret`, needed only by
  quic-go's TestHKDF (it used a go:linkname too).
- Test-only patches are numbered 009x in each series (e.g. TLS 0090/0091, QUIC 0090/0091): they
  adapt upstream tests to the fork and never change non-test code. Each is listed in
  `third_party/EXCLUSIONS.md` with its reason.

Phase 1 (TLS-002..005, see the plan): RFC 7250 messages; RPK profile with mandatory mutual
authentication and mandatory Verify; strict Ed25519 (keys and CertificateVerify); no
resumption/0-RTT. Never add `client_certificate_type` to CertificateRequest.

Phase 2: keep the datagram codec, reassembly and admission policy in handwritten code.
QUIC-002 introduces the per-connection datagram writer, address validation and migration hooks
used by the binding. QUIC-003 exposes liveness and stream state for duplicate connections.
QUIC-004 keeps path probes within the unvalidated wire budget. Keep plain QUIC available
in builds tagged `ed3k_interop` for the independent §4.1 interop harness.
QUIC-005 routes receive credit using direction and actual wire size, and
lifts the binding limit only after QUIC validates the path. Account for UDP bytes on each unvalidated peer address, including fragment overhead
and padding. Only completed authenticated handshakes enter the connection budget.

Phase 3: keep framing, compression and Hello in the handwritten `protocol/` package.
`proto/ed3k.proto` is the unmodified schema at the commit in UPSTREAM.lock.
Regenerate `proto/ed3k.pb.go` with `proto/generate.sh` and the pinned tools. QUIC-006
exposes stream opening time and unread length after FIN, confirms delivery of
the Error sent for a malformed Hello, and lets the binding send PROTOCOL if
the connection idles while Hello is pending.

## Rules (from the approval of 2026-12-11)

1. TLS-006 belongs to phase 0 (QUIC-001 needs it). Phase 0 ends with a fork that behaves like
   upstream, before any RFC 7250 code.
2. (Ended 2026-12-26: the author approved binaries and the owner had ed3k integrated for 1.4.0;
   the check script is gone.) Dependency isolation is checked for real: `go mod tidy` sees all build tags, so the root module
   must never import `mymule/ed3k`; a test/check proves the classic binary links nothing of ed3k.
3. OpenSSL interop is not "the handshake finished": check the negotiated certificate type, the
   expected identity and proof of possession; use a libssl harness when the CLI cannot.
4. Do not force NO_KEY/WRONG_PEER application closes where a TLS alert aborts earlier; reject a
   wrong peer before revealing our identity.
5. Vulnerability watch covers every copied or shimmed component: Go stdlib crypto/tls and the
   copied internal packages, quic-go, golang.org/x/{crypto,net,sys}, edwards25519, blake3.
6. Workflows run manually (workflow_dispatch) during development; all mandatory checks must have
   passed before the branch is integrated.
7. Root module Go 1.27.5: done in its own commit (ff5be48).
8. Record exact container image digests and dependency versions used by interop runs.
9. No identity is considered authenticated or exposed to the rest of MyMule before
   CertificateVerify and Finished have both been verified.

Also: no binaries published, nothing merged into master, small coherent commits, no crypto
primitives of our own (use Go stdlib, edwards25519, blake3).

## Local environment facts

- Go 1.27.5 toolchain; use the shared caches:
  `S=/tmp/claude-1000/-home-sergio-repos-mymule/19314765-a6f2-4c55-947e-aaf025b81f60/scratchpad;
  export PATH=$HOME/.local/go/bin:$PATH GOCACHE=$S/gocache GOMODCACHE=$S/gomod GOPATH=$S/gopath GOFLAGS=-mod=mod`
- No C compiler (so no `-race` locally; race runs in GitHub Actions), no Docker, OpenSSL 3.0 only.
  Rust (cargo) exists but crates needing a C compiler (ring, aws-lc) do not build here.
- Commits: author/committer `i234dev <352620420+i234dev@users.noreply.github.com>` (already the
  repo-local git config), a `Co-Authored-By` trailer identifying the contributing agent, and a
  short imperative subject in English. Follow the push authorization in `HANDOFF.md` §2bis.
  The standing authorization covers the `ed3k` branch with `[skip ci]` and its manual workflows.
- Reference forks for reading: go-iroh and quic-go-ton clones exist under
  `$S/iroh/src` and `$S/ton/src` (read-only references; copy nothing without noting provenance).
