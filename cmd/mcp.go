package cmd

import (
	"fmt"
	"os"

	"github.com/confidential-dot-ai/TEErminator/internal/mcpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
)

func newMCPCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "Serve read-only MCP tools over stdio",
		Long: `Serve TEErminator's MCP tools over stdin and stdout until stdin closes.

list_remotes lists the configured remotes, their pins and the trusted CAs.
check_remotes checks the live trust status of every remote, or of one, and does
not record it. Neither tool changes the config or returns a token.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			protocolOut, err := reserveStdout()
			if err != nil {
				return fmt.Errorf("reserving stdout for MCP: %w", err)
			}
			transport := &mcp.IOTransport{Reader: os.Stdin, Writer: protocolOut}
			return mcpserver.New(Version).Run(cmd.Context(), transport)
		},
	}
}
