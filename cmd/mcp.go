package cmd

import (
	"github.com/confidential-dot-ai/TEErminator/internal/mcpserver"
	"github.com/spf13/cobra"
)

func newMCPCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "Serve read-only MCP tools over stdio",
		Long: `Serve TEErminator's MCP tools over stdin and stdout until stdin closes.

list_remotes lists the configured remotes, their pins and the trusted CAs.
check_remotes checks the live trust status of every remote, or of one, and does
not record it. Neither tool changes the config or returns a token.

On Unix the command keeps stdout for the protocol and points file descriptor 1
at stderr for the rest of the process, so a program that mounts this command
runs it as the only thing writing to stdout.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return mcpserver.ServeStdio(cmd.Context(), Version)
		},
	}
}
