package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// useConfigDir points config.Load at an empty temp directory and returns the
// config file path inside it.
func useConfigDir(t *testing.T) string {
	t.Helper()
	// os.UserConfigDir reads XDG_CONFIG_HOME on Linux, HOME on macOS and
	// AppData on Windows.
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("AppData", dir)
	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// writeConfig stores cfg as compact JSON, which config.Save never writes.
func writeConfig(t *testing.T, cfg config.Config) []byte {
	t.Helper()
	path := useConfigDir(t)
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

// connect returns a client session to a fresh server over in-memory transports.
func connect(t *testing.T) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	serverSide, clientSide := mcp.NewInMemoryTransports()
	ss, err := New("test").Connect(ctx, serverSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "test"}, nil).Connect(ctx, clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cs.Close()
		_ = ss.Wait()
	})
	return cs
}

// call runs a tool and fails the test on a protocol error.
func call(t *testing.T, cs *mcp.ClientSession, name string, args any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

// structured decodes a successful result's structured content into out.
func structured(t *testing.T, res *mcp.CallToolResult, out any) {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool error: %s", resultText(res))
	}
	data, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		t.Fatal(err)
	}
}

func resultText(res *mcp.CallToolResult) string {
	var text strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text.WriteString(tc.Text)
		}
	}
	return text.String()
}

// marshalled is the whole result as the client receives it.
func marshalled(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// countingTLSServer serves handler over TLS and counts the connections dialled to it.
func countingTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var dials atomic.Int64
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			dials.Add(1)
		}
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, &dials
}

// trustedCert stores ts's certificate the way `certs add` would.
func trustedCert(ts *httptest.Server) config.Cert {
	return config.Cert{
		CommonName: "test-ca",
		PEM:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})),
	}
}

var okHandler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

func TestToolsAreReadOnlyAndTakeOnlyLocal(t *testing.T) {
	useConfigDir(t)
	tools, err := connect(t).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names, inputs []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s is not marked read-only", tool.Name)
		}
		schema, _ := tool.InputSchema.(map[string]any)
		if schema["additionalProperties"] != false {
			t.Errorf("%s accepts arguments beyond its schema: %v", tool.Name, schema)
		}
		properties, _ := schema["properties"].(map[string]any)
		if tool.Name == "list_remotes" && len(properties) != 0 {
			t.Errorf("list_remotes takes input %v, want none", properties)
		}
		for property := range properties {
			inputs = append(inputs, property)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"check_remotes", "list_remotes"}) {
		t.Errorf("tools = %v, want exactly check_remotes and list_remotes", names)
	}
	if !slices.Equal(inputs, []string{"local"}) {
		t.Errorf("input properties = %v, want only local", inputs)
	}
}

func TestToolsDoNotWriteTheConfig(t *testing.T) {
	t.Run("an existing config is left byte-identical", func(t *testing.T) {
		ts, _ := countingTLSServer(t, okHandler)
		stored := writeConfig(t, config.Config{
			Remotes: []config.Remote{{Local: "127.0.0.1:8080", Remote: ts.URL, Status: config.StatusVerified}},
			Certs:   []config.Cert{trustedCert(ts)},
		})
		cs := connect(t)
		call(t, cs, "list_remotes", nil)
		var checked checkOutput
		structured(t, call(t, cs, "check_remotes", nil), &checked)
		if got := checked.Remotes[0].Status; got != config.StatusUntrusted {
			t.Fatalf("live status = %s, want Untrusted so it differs from the stored Verified", got)
		}
		path, _ := config.Path()
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, stored) {
			t.Fatalf("config changed:\nbefore %s\nafter  %s", stored, after)
		}
	})

	t.Run("a missing config is not created", func(t *testing.T) {
		path := useConfigDir(t)
		cs := connect(t)
		call(t, cs, "list_remotes", nil)
		call(t, cs, "check_remotes", nil)
		if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
			t.Fatalf("stat %s = %v, want it not to exist", filepath.Dir(path), err)
		}
	})
}

// TestToolOutputCarriesNoSecrets places markers in every secret a config can
// hold and requires them absent from each tool's whole result.
func TestToolOutputCarriesNoSecrets(t *testing.T) {
	ts, _ := countingTLSServer(t, okHandler)
	ca := trustedCert(ts)
	ca.CommonName = "canamemarker"
	host := strings.TrimPrefix(ts.URL, "https://")
	pemLines := strings.Split(ca.PEM, "\n")
	writeConfig(t, config.Config{
		Remotes: []config.Remote{
			{
				Local:        "127.0.0.1:8080",
				Remote:       "https://usermarker:passmarker@" + host + "/v1/?key=querymarker#fragmarker",
				Token:        "tokenmarker",
				DiscoveryURL: "https://discoverymarker/",
				Pin:          &config.CertPin{SHA256: "pinmarker", PEM: "pinpemmarker"},
			},
			{
				Local:  "127.0.0.1:8081",
				Remote: "https://usermarker:passmarker@" + host + "/%zz?key=querymarker",
				Token:  "tokenmarker",
			},
		},
		Certs: []config.Cert{ca},
	})
	withheld := []string{
		"tokenmarker", "usermarker", "passmarker", "querymarker", "fragmarker",
		"discoverymarker", "pinmarker", "pinpemmarker", "BEGIN CERTIFICATE", pemLines[len(pemLines)/2],
		"canamemarker",
	}
	cs := connect(t)
	for _, tool := range []string{"list_remotes", "check_remotes"} {
		res := call(t, cs, tool, nil)
		if res.IsError {
			t.Fatalf("%s: %s", tool, resultText(res))
		}
		out := marshalled(t, res)
		for _, marker := range withheld {
			if strings.Contains(out, marker) {
				t.Errorf("%s result contains %q: %s", tool, marker, out)
			}
		}
	}
}
