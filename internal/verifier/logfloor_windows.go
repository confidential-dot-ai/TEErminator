//go:build windows

package verifier

import (
	"math"
	"os"

	"golang.org/x/sys/windows"
)

// lockExclusive blocks until f holds an exclusive lock. Closing f releases it.
func lockExclusive(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, math.MaxUint32, math.MaxUint32, new(windows.Overlapped))
}
