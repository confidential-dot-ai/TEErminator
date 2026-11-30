//go:build !unix || aix

package cmd

import "os"

func reserveStdout() (*os.File, error) {
	return os.Stdout, nil
}
