// ed3k QUIC-091 (test only, not upstream): run this package's tests with the
// GODEBUG default that upstream quic-go v0.66.0 gets from its go.mod
// ("go 1.26.0"). ed3k's go.mod says go 1.27.5, whose default client key
// shares (X25519MLKEM768 and P-384) make TestHelloRetryRequest's server
// (P-384 only) accept without a HelloRetryRequest.

//go:debug tlsdemote256ecc=0

package handshake
