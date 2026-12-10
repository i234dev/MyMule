// Shim for internal/cpu (GOROOT-private), as used by the generated copy of
// crypto/tls. crypto/tls reads only a few feature bits (AES, PCLMULQDQ,
// SSE4.1, SSSE3 on x86; AES, PMULL on arm64; AES, AESCTR, GHASH on s390x) to
// decide whether AES-GCM has hardware support, which changes only the
// PREFERENCE ORDER of cipher suites (AES-GCM vs ChaCha20-Poly1305), never
// which suites are allowed nor any computation. The values come from
// golang.org/x/sys/cpu, which detects the same CPUID/HWCAP/sysctl bits as the
// runtime's internal/cpu.
package cpu

import "golang.org/x/sys/cpu"

var (
	X86   = &cpu.X86
	ARM64 = &cpu.ARM64
	S390X = &cpu.S390X
)
