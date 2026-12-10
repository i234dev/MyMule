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

Excluded directories come from `UPSTREAM.lock` (`excluded_dirs`); test
exclusions for quic-go, if any, are added by the quic-go work (QUIC-001 and
later) and must be recorded here.
