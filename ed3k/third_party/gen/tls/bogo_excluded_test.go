// Added by the ed3k fork (not upstream Go); same license as this package.

package tls

// bogoShim replaces the BoGo shim of the excluded bogo_shim_test.go (see
// third_party/EXCLUSIONS.md); TestMain only calls it with -bogo-mode.
func bogoShim() { panic("tls: the BoGo shim is excluded from the ed3k fork") }
