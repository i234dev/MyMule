// Shim for crypto/internal/fips140/sha256 (GOROOT-private), as used by the
// generated copy of crypto/internal/fips140/tls12. tls12.MasterSecret only
// names *sha256.Digest in a type switch that decides whether to record a
// FIPS "non-approved" service indicator event. This placeholder type is never
// instantiated, so the switch always takes the non-approved branch, which
// calls the no-op shim fips140.RecordNonApproved: the derived secret is the
// same as upstream's, only the (unused) indicator differs.
package sha256

// Digest is never instantiated; see the package comment.
type Digest struct{}
