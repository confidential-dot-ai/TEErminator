package cmd

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestSetupCommandsMountsMCP(t *testing.T) {
	host := &cobra.Command{Use: "host"}
	SetupCommands(host, "host teerminator", StartOptions{})
	found, _, err := host.Find([]string{"mcp"})
	if err != nil || found == host || found.Name() != "mcp" {
		t.Fatalf("host.Find(mcp) = %v, %v; want the mcp command mounted under another root", found, err)
	}
}
