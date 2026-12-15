package proxy

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEachRequestIsLoggedWithoutSecrets(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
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
