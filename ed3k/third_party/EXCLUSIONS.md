# Upstream tests excluded from, or reduced in, the generated trees

Every exclusion is applied by the generator (`tools/upstream-sync`), never by
editing `gen/` by hand. Each one is listed here with its mechanism and reason.
Everything not listed runs as upstream wrote it.

## gen/tls (Go 1.27.5 crypto/tls)

### Files not copied (`tlsDropped` in `tools/upstream-sync/copy.go`)

| File | Reason |
|------|--------|
| `bogo_shim_test.go`, `bogo_shim_unix_test.go`, `bogo_shim_notunix_test.go` | BoGo: `TestBogoSuite` clones BoringSSL with git over the network and runs its Go test runner against this binary as a shim. Needs network and an external checkout; the shim side also needs `crypto/internal/cryptotest.FetchModule`. (Also not copied: `bogo_config.json`, which only those files read.) |
| `link_test.go` | `TestLinkerGC` writes programs that import GOROOT's `crypto/tls`, builds them and inspects symbols with `go tool nm`. It tests the standard library's linker behaviour, not this copy. |
| `example_test.go` | Compile-only examples (none has an `// Output:` comment, so none ever runs). Two of them hand a `*tls.Config` to `net/http`, which only accepts `*crypto/tls.Config`, so the file cannot compile against a fork. |

### Test patches (`patches/tls/009x-*.patch`)

| Patch | Test | Reason |
|-------|------|--------|
| `0090-test-exclusions.patch` | `bogo_excluded_test.go` (new) | `TestMain` (handshake_test.go) still references `bogoShim` from the dropped BoGo file; a stub that panics is added. It is only reachable with `-bogo-mode`. |
| `0090-test-exclusions.patch` | `BenchmarkHandshakeServer` (via `benchmarkHandshakeServer`) | Skipped (`b.Skip`). It records a handshake and replays it, which needs deterministic server randomness through `crypto/internal/rand.SetTestingReader`, a hook that exists only inside the standard library (`shim/rand` is a no-op). Benchmark only, no test is affected. |
| `0091-test-certificates-gofmt.patch` | `TestGenerateCertificates` | Not excluded, adapted: compares the regenerated `certificates_test.go` modulo gofmt, because upstream's file is not gofmt-clean and the generator gofmt's every file. |

### Shim-level skips

| Shim function | Tests affected | Reason |
|---------------|----------------|--------|
| `shim/cryptotest.RerunWithFIPS140Enforced` | `TestFIPSServerProtocolVersion`, `TestFIPSServerCipherSuites`, `TestFIPSServerCurves`, `TestFIPSServerSignatureAndHash` (fips140_test.go) | FIPS-only. Upstream calls it at the END of each test to re-run the test in a subprocess with `GODEBUG=fips140=only`. All subtests before that call run and pass (with `fips140tls.Force()` exercising the FIPS policy paths); the shim then calls `t.Skip`, so `go test` reports the four tests as SKIP. The ed3k fork is not a FIPS 140-3 module and does not work in `fips140=only` mode (patch 0001: stdlib `cipher.NewGCM` refuses caller-chosen nonces there). |

## gen/tlsdeps

Upstream has no tests in the copied files (`tls13.go`, `tls12.go`,
`byteorder.go` x2); nothing excluded. Their behaviour is covered by the
crypto/tls tests (key schedule, PRF, recorded handshakes in `testdata/`).

## gen/quic

Excluded directories come from `UPSTREAM.lock` (`excluded_dirs`): `http3`,
`interop`, `example`, `integrationtests`, `metrics` (not part of the QUIC
transport ed3k uses; their tests go with them), plus `.github`,
`.clusterfuzzlite`, `assets` (no Go packages). No test file of a copied
package depends on an excluded directory, and no individual test of a copied
package is excluded: every test of every copied package is compiled and run.

### Test patches (`patches/quic/009x-*.patch`)

| Patch | Test | Reason |
|-------|------|--------|
| `0090-test-hkdf-tls-exports.patch` | `TestHKDF`, `BenchmarkHKDFExpandLabel*` (internal/handshake/hkdf_test.go) | Not excluded, adapted: the test reaches crypto/tls's `cipherSuitesTLS13` and `(*cipherSuiteTLS13).nextTrafficSecret` with go:linkname, which would target the standard library rather than the fork (and does not link). It now calls the fork's `QUICCipherSuitesTLS13` (TLS-006) and `QUICNextTrafficSecret` (TLS-007); the rest of the test is upstream's. |
| `0091-test-handshake-godebug.patch` | all of internal/handshake, in practice `TestHelloRetryRequest` (crypto_setup_test.go) | Not excluded, adapted: adds a test file with `//go:debug tlsdemote256ecc=0`, the GODEBUG default upstream's tests get from quic-go's `go 1.26.0` line. Under ed3k's `go 1.27.5` default, a client with empty CurvePreferences sends X25519MLKEM768 and P-384 key shares, so the P-384-only server of the test never sends the HelloRetryRequest it asserts. The package passes with `GODEBUG=tlsdemote256ecc=0` and without the patch, i.e. the fork matches Go 1.27.5; production code keeps Go 1.27.5's defaults. |
| `0092-test-datagram-config.patch` | `TestConfigClone`, `TestConfigDefaultValues` and `TestDatagramBindingCallbacks` | Accounts for the three new function fields in the exhaustive Config tests. A new test calls all three after cloning and populating defaults. |
| `0093-test-route-credit.patch` | `TestDatagramWriterStartsUnvalidated`, `TestDatagramCreditBelongsToUnvalidatedServerRoutes` and `TestDatagramRoleMismatchDropsBeforeQUIC` | Adds checks for the binding's token, role and wire-credit invariants. |

### Not run here, by upstream's own conditions

| Test / mode | Reason |
|-------------|--------|
| `TestForcingReceiveBufferSize`, `TestForcingSendBufferSize` (internal/udp/conn_linux_test.go) | Upstream skips them unless run as root (SO_RCVBUFFORCE/SO_SNDBUFFORCE need CAP_NET_ADMIN). Reported as SKIP locally; they run where the tests run as root. |
| `internal/handshake/tls_config_go126_test.go` | Build tag `!go1.27`: upstream code for Go < 1.27, not compiled with the Go 1.27.5 toolchain (same as upstream on Go 1.27). |
| Linux-only, Darwin-only, FreeBSD-only tests (`send_conn_linux_test.go`, `internal/udp/conn_linux_test.go`, `conn_darwin_test.go`, ...) | Upstream build tags. Locally only the linux/amd64 set runs; the other GOOS/GOARCH targets (windows, darwin, freebsd × amd64, arm64) are cross-compiled and vetted (`go vet` type-checks their test files) but not executed. To run in CI on those platforms. |
| `-race` | No C compiler locally (race needs cgo). To run in CI (`go test -race ./third_party/gen/quic/...`). |
| `mockgen.go` files (build tags `gomock \|\| generate`) | Upstream code generation directives (`go generate` with mockgen), not tests. The generated `mock_*_test.go` files are copied and used as upstream ships them. |
