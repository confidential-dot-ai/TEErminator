package mcpserver

import (
	"context"
	"fmt"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ServeStdio serves the MCP tools over stdin and stdout until stdin closes.
func ServeStdio(ctx context.Context, version string) error {
	protocolOut, err := reserveStdout()
	if err != nil {
		return fmt.Errorf("reserving stdout for MCP: %w", err)
	}
	if protocolOut != os.Stdout {
		// The transport has stopped writing, so a close error loses nothing.
		defer func() { _ = protocolOut.Close() }()
	}
	return New(version).Run(ctx, &mcp.IOTransport{Reader: os.Stdin, Writer: protocolOut})
}
