//go:build !windows

package update

import (
	"errors"
	"fmt"
	"os"
)

// Keep the executable name live through the whole replacement, even if the
// process is interrupted. A copy also works on filesystems without hard links.
func replaceExecutable(exe, incoming, backup string) error {
	if err := os.Link(exe, backup); err != nil {
		if errors.Is(err, os.ErrExist) {
			return err
		}
		f, err := os.Open(exe)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := writeExecutable(backup, f); err != nil {
			return fmt.Errorf("keeping a copy of the running version: %w", err)
		}
	}
	if err := os.Rename(incoming, exe); err != nil {
		return errors.Join(fmt.Errorf("putting the new executable in place: %w", err), os.Remove(backup))
	}
	return nil
}
