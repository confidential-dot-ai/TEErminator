//go:build unix && !aix

package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

// mcpChildEnv makes the test binary run `teerminator mcp` instead of the tests.
const mcpChildEnv = "TEERMINATOR_TEST_MCP_CHILD"

const strayLine = "stray line from a logger that holds os.Stdout"

func TestMain(m *testing.M) {
	if os.Getenv(mcpChildEnv) == "1" {
		os.Exit(runMCPChild())
	}
	os.Exit(m.Run())
}

func runMCPChild() int {
	// stray stands for a logger that captured os.Stdout before the server started.
	stray := os.Stdout
	root := newRootCmd()
	SetupCommands(root, DefaultName, StartOptions{})
	root.SetArgs([]string{"mcp"})
	err := root.Execute()
	fmt.Fprintln(stray, strayLine)
	if err != nil {
		return 1
	}
	return 0
}

// TestMCPStdoutCarriesOnlyProtocolFrames runs `teerminator mcp` as a child
// process, calls both tools, closes stdin and reads every stdout line.
func TestMCPStdoutCarriesOnlyProtocolFrames(t *testing.T) {
	failing := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer failing.Close()

	for _, tc := range []struct {
		name    string
		remotes []config.Remote
	}{
		{"no config file", nil},
		// The server's certificate is not trusted, so the check fails.
		{"a failing remote", []config.Remote{{Local: "127.0.0.1:8080", Remote: failing.URL}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", dir)
			t.Setenv("HOME", dir)
			t.Setenv("AppData", dir)
			if tc.remotes != nil {
				if err := (&config.Config{Remotes: tc.remotes}).Save(); err != nil {
					t.Fatal(err)
				}
			}

			child := exec.Command(os.Args[0])
			child.Env = append(os.Environ(), mcpChildEnv+"=1")
			stdin, err := child.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			child.Stderr = &stderr
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			frames := bufio.NewScanner(stdout)

			sendFrame(t, stdin, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`)
			awaitResponse(t, frames, 1)
			sendFrame(t, stdin, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
			sendFrame(t, stdin, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_remotes","arguments":{}}}`)
			awaitResponse(t, frames, 2)
			sendFrame(t, stdin, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_remotes","arguments":{}}}`)
			awaitResponse(t, frames, 3)
			if err := stdin.Close(); err != nil {
				t.Fatal(err)
			}
			for frames.Scan() {
				requireJSONRPC(t, frames.Bytes())
			}
			if err := frames.Err(); err != nil {
				t.Fatal(err)
			}
			if err := child.Wait(); err != nil {
				t.Fatalf("teerminator mcp exited with %v after stdin closed; stderr:\n%s", err, stderr.String())
			}
			if !strings.Contains(stderr.String(), strayLine) {
				t.Fatalf("stderr does not hold the stray write; stderr:\n%s", stderr.String())
			}
		})
	}
}

func sendFrame(t *testing.T, w io.Writer, frame string) {
	t.Helper()
	if _, err := io.WriteString(w, frame+"\n"); err != nil {
		t.Fatal(err)
	}
}

// awaitResponse reads stdout lines, each a JSON-RPC message, until the response to id.
func awaitResponse(t *testing.T, frames *bufio.Scanner, id int) {
	t.Helper()
	for frames.Scan() {
		if msg := requireJSONRPC(t, frames.Bytes()); msg.ID == id {
			if msg.Result == nil {
				t.Fatalf("request %d failed: %s", id, frames.Bytes())
			}
			return
		}
	}
	t.Fatalf("stdout ended before the response to request %d: %v", id, frames.Err())
}

type jsonrpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
}

func requireJSONRPC(t *testing.T, line []byte) jsonrpcMessage {
	t.Helper()
	var msg jsonrpcMessage
	if err := json.Unmarshal(line, &msg); err != nil || msg.JSONRPC != "2.0" {
		t.Fatalf("stdout line is not a JSON-RPC 2.0 message: %q", line)
	}
	return msg
}
