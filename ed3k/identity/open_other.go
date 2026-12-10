//go:build !unix

package identity

// openKeyFlags: no O_NOFOLLOW or O_NONBLOCK here; LoadNodeKey relies on its
// Lstat check and on comparing it with the opened file (os.SameFile).
const openKeyFlags = 0
