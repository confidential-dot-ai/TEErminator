//go:build unix

package verifier

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// lockExclusive blocks until f holds an exclusive lock. Closing f releases it.
func lockExclusive(f *os.File) error {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
