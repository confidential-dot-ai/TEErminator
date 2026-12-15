package proxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// logsOfThisTest sends the default logger to a buffer until the test ends.
func logsOfThisTest(t *testing.T) *lockedBuffer {
	t.Helper()
	logs := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return logs
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func TestEachRequestIsLoggedWithoutSecrets(t *testing.T) {
	logs := logsOfThisTest(t)
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")
	remoteName := "127.0.0.1:0"

	send(t, tunnel, http.Header{"X-Api-Key": {testLocalKey}})
	send(t, tunnel, http.Header{"Authorization": {"Bearer wrong-key"}})

	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	want := []string{
		"msg=request remote=" + remoteName + " method=POST path=/v1/messages status=200 caller=" + fingerprintOf(testLocalKey),
		"msg=request remote=" + remoteName + " method=POST path=/v1/messages status=401 caller=none",
	}
	if len(lines) != len(want) {
		t.Fatalf("log = %q, want %d lines", lines, len(want))
	}
	for i, line := range lines {
		if !strings.HasSuffix(line, want[i]) {
			t.Errorf("log line %d = %q, want it to end with %q", i, line, want[i])
		}
	}
	for _, secret := range []string{testLocalKey, "stored-token", "wrong-key", "beta"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("log %q contains %q", logs.String(), secret)
		}
	}
}

func TestARequestWhoseReplyIsCutIsLogged(t *testing.T) {
	logs := logsOfThisTest(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("cut short"))
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "")

	if resp, err := http.Get("http://" + tunnel.Addr() + "/v1/models"); err == nil {
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "msg=request") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := strings.Count(logs.String(), "msg=request "); got != 1 {
		t.Errorf("log %q holds %d request lines for a reply cut short, want 1", logs.String(), got)
	}
}
