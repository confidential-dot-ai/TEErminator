package cmd

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/spf13/cobra"
)

var localKeyPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func run(t *testing.T, cmd *cobra.Command, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func storedRemote(t *testing.T) config.Remote {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Remotes) != 1 {
		t.Fatalf("config holds %d remotes, want one", len(cfg.Remotes))
	}
	return cfg.Remotes[0]
}

func TestRemoteAuthGivesALocalKeyWithoutPrintingIt(t *testing.T) {
	useTempConfigDir(t)
	if err := (&config.Config{Remotes: []config.Remote{{Local: "127.0.0.1:8080", Remote: "https://lb.example"}}}).Save(); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("stored-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := run(t, newRemoteAuthCmd("teerm"), "127.0.0.1:8080", tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	key := storedRemote(t).LocalKey
	if !localKeyPattern.MatchString(key) {
		t.Fatalf("local key after remote auth = %q, want 32 bytes in hex", key)
	}
	if strings.Contains(out, key) || strings.Contains(out, "stored-token") {
		t.Errorf("remote auth printed %q, which holds the local key or the token", out)
	}

	if _, err := run(t, newRemoteAuthCmd("teerm"), "127.0.0.1:8080", tokenFile); err != nil {
		t.Fatal(err)
	}
	if got := storedRemote(t).LocalKey; got != key {
		t.Errorf("local key after a second remote auth = %q, want %q kept", got, key)
	}
}

func TestRemoteAuthRefusesAnEmptyToken(t *testing.T) {
	useTempConfigDir(t)
	stored := config.Remote{Local: "127.0.0.1:8080", Remote: "https://lb.example", Auth: config.AuthToken, Token: "stored-token", LocalKey: "old-key"}
	if err := (&config.Config{Remotes: []config.Remote{stored}}).Save(); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"empty": "", "newline": "\n", "blank": " \t\r\n"} {
		t.Run(name, func(t *testing.T) {
			tokenFile := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tokenFile, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := run(t, newRemoteAuthCmd("teerm"), "127.0.0.1:8080", tokenFile); err == nil {
				t.Errorf("remote auth with token file %q succeeded, want an error", content)
			}
			if got := storedRemote(t); got.Token != stored.Token || got.LocalKey != stored.LocalKey {
				t.Errorf("after a refused remote auth, the remote has token %q and local key %q, want %q and %q", got.Token, got.LocalKey, stored.Token, stored.LocalKey)
			}
		})
	}
}

func TestRemoteLocalKeyPrintsAndRotateReplacesIt(t *testing.T) {
	useTempConfigDir(t)
	if err := (&config.Config{Remotes: []config.Remote{
		{Local: "127.0.0.1:8080", Remote: "https://lb.example", Token: "stored-token", LocalKey: "old-key"},
		{Local: "127.0.0.1:8081", Remote: "https://lb.example"},
	}}).Save(); err != nil {
		t.Fatal(err)
	}

	if out, err := run(t, newRemoteLocalKeyCmd("teerm"), "1"); err != nil || out != "old-key\n" {
		t.Errorf("remote local-key 1 = %q, %v, want the stored key", out, err)
	}
	out, err := run(t, newRemoteRotateLocalKeyCmd("teerm"), "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	rotated := cfg.Remotes[0].LocalKey
	if !localKeyPattern.MatchString(rotated) {
		t.Errorf("local key after rotate-local-key = %q, want a new key of 32 bytes in hex", rotated)
	}
	if strings.Contains(out, rotated) {
		t.Errorf("rotate-local-key printed %q, which holds the new key", out)
	}
	if out, err := run(t, newRemoteLocalKeyCmd("teerm"), "127.0.0.1:8080"); err != nil || out != rotated+"\n" {
		t.Errorf("remote local-key after rotation = %q, %v, want the new key", out, err)
	}

	for name, newCmd := range map[string]func(string) *cobra.Command{"local-key": newRemoteLocalKeyCmd, "rotate-local-key": newRemoteRotateLocalKeyCmd} {
		cmd := newCmd("teerm")
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		if _, err := run(t, cmd, "127.0.0.1:8081"); err == nil || !strings.Contains(err.Error(), "stores no token") {
			t.Errorf("remote %s for a remote without a token = %v, want an error that it stores no token", name, err)
		}
	}
}

func TestStartGivesALocalKeyToAConfigWithATokenAndNone(t *testing.T) {
	useTempConfigDir(t)
	var (
		mu       sync.Mutex
		received []string
	)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		received = append(received, r.Header.Get("Authorization"))
	}))
	defer backend.Close()
	local := freeAddr(t)
	if err := (&config.Config{Remotes: []config.Remote{{Local: local, Remote: backend.URL, Auth: config.AuthToken, Token: "stored-token"}}}).Save(); err != nil {
		t.Fatal(err)
	}

	var out syncBuffer
	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	start := newStartCmd("teerm", StartOptions{Out: &out})
	start.SilenceUsage, start.SilenceErrors = true, true
	go func() { stopped <- start.ExecuteContext(ctx) }()
	defer func() {
		stop()
		if err := <-stopped; err != nil {
			t.Errorf("start = %v", err)
		}
	}()

	waitForListener(t, local)
	key := storedRemote(t).LocalKey
	if !localKeyPattern.MatchString(key) {
		t.Fatalf("local key after start = %q, want 32 bytes in hex", key)
	}
	if strings.Contains(out.String(), key) {
		t.Errorf("start printed %q, which holds the local key", out.String())
	}
	if status := statusWithKey(t, local, ""); status != http.StatusUnauthorized {
		t.Errorf("a request without the local key = %d, want %d", status, http.StatusUnauthorized)
	}
	if status := statusWithKey(t, local, key); status != http.StatusOK {
		t.Errorf("a request with the local key = %d, want %d", status, http.StatusOK)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 || received[0] != "Bearer stored-token" {
		t.Errorf("the remote received Authorization %q, want one with the stored token", received)
	}
}

func waitForListener(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err := net.Dial("tcp", addr); err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("nothing listens on %s", addr)
}

func statusWithKey(t *testing.T, local, key string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+local+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("X-Api-Key", key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// syncBuffer is a bytes.Buffer the daemon can write while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
