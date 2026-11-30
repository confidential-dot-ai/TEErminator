//go:build unix && !aix

package mcpserver

import (
	"os"

	"golang.org/x/sys/unix"
)

// reserveStdout returns a duplicate of stdout for the MCP transport and points
// descriptor 1 at stderr, so a write by anything else lands on stderr.
func reserveStdout() (*os.File, error) {
	fd, err := unix.Dup(unix.Stdout)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.Dup2(unix.Stderr, unix.Stdout); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "mcp-stdout"), nil
}
