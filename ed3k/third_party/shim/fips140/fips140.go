// Shim for crypto/internal/fips140 (GOROOT-private), as used by the generated
// copies of crypto/internal/fips140/tls12 and tls13. Upstream, RecordApproved
// and RecordNonApproved only update the FIPS 140-3 service indicator, which is
// observable solely through crypto/internal/fips140 itself (and is not set at
// all outside FIPS mode in a way that changes any result). They never change
// the output of a computation, so no-ops are behaviour-identical in non-FIPS
// mode.
package fips140

// RecordApproved is a no-op (service indicator only).
func RecordApproved() {}

// RecordNonApproved is a no-op (service indicator only).
func RecordNonApproved() {}
