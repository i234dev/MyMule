//go:build !windows

package main

import (
	"os"
	"syscall"
)

func restart(exe string, env []string) error {
	return syscall.Exec(exe, os.Args, env)
}
