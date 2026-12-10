//go:build unix

package identity

import "syscall"

// openKeyFlags are added to O_RDONLY when LoadNodeKey opens the key file:
// O_NOFOLLOW refuses a symbolic link even if one replaced the file after the
// Lstat, and O_NONBLOCK keeps the open from blocking on a FIFO that replaced
// it (the fstat that follows then refuses anything but a regular file).
const openKeyFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
