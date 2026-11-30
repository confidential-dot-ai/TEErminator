//go:build !unix || aix

package mcpserver

import "os"

func reserveStdout() (*os.File, error) {
	return os.Stdout, nil
}
