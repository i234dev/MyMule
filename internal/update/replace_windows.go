package update

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func replaceExecutable(exe, incoming, backup string) error {
	from, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	to, err := syscall.UTF16PtrFromString(backup)
	if err != nil {
		return err
	}
	// Move the running image out of the way and keep any existing backup.
	if err := syscall.MoveFile(from, to); err != nil {
		return fmt.Errorf("keeping the running version: %w", err)
	}
	if err := os.Rename(incoming, exe); err != nil {
		return errors.Join(fmt.Errorf("putting the new executable in place: %w", err), os.Rename(backup, exe))
	}
	return nil
}
