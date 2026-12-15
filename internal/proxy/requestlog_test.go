package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestAProtocolSwitchIsLoggedAndClosedWhenTheTunnelStops(t *testing.T) {
	logs := logsOfThisTest(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_, _ = io.Copy(conn, buffered)
	}))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")

	conn, err := net.Dial("tcp", tunnel.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, "GET /v1/realtime HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: echo\r\nAuthorization: Bearer "+testLocalKey+"\r\n\r\n")
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status = %d, want %d", resp.StatusCode, http.StatusSwitchingProtocols)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "ping")
	echoed := make([]byte, 4)
	if _, err := io.ReadFull(reader, echoed); err != nil || string(echoed) != "ping" {
		t.Fatalf("echo = %q, %v, want %q", echoed, err, "ping")
	}

	if err := tunnel.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read after Stop = %v, want the upgraded connection closed", err)
	}
	want := "method=GET path=/v1/realtime status=101 caller=" + fingerprintOf(testLocalKey)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), want) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(logs.String(), want) {
		t.Errorf("log %q holds no line for the protocol switch", logs.String())
	}
}

func TestAProtocolSwitchPassesOnAHalfClose(t *testing.T) {
	logsOfThisTest(t)
	received := make(chan string, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\nbye")
		_ = conn.(*net.TCPConn).CloseWrite()
		rest, _ := io.ReadAll(buffered)
		received <- string(rest)
	}))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")

	conn, err := net.Dial("tcp", tunnel.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET /v1/realtime HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: echo\r\nAuthorization: Bearer "+testLocalKey+"\r\n\r\n")
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status = %d, want %d", resp.StatusCode, http.StatusSwitchingProtocols)
	}
	if got, err := io.ReadAll(reader); err != nil || string(got) != "bye" {
		t.Fatalf("read until the remote half-closed = %q, %v, want %q", got, err, "bye")
	}
	_, _ = io.WriteString(conn, "late")
	_ = conn.(*net.TCPConn).CloseWrite()
	select {
	case got := <-received:
		if got != "late" {
			t.Errorf("remote received %q after its half-close, want %q", got, "late")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("remote received nothing after its half-close")
	}
}

func TestAStreamedReplyIsFlushedThroughTheLog(t *testing.T) {
	logsOfThisTest(t)
	firstRead := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: 1\n\n")
		_ = http.NewResponseController(w).Flush()
		select {
		case <-firstRead:
		case <-time.After(5 * time.Second):
		}
		_, _ = io.WriteString(w, "data: 2\n\n")
	}))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "")

	got := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + tunnel.Addr() + "/v1/stream")
		if err != nil {
			got <- err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		line, _ := bufio.NewReader(resp.Body).ReadString('\n')
		got <- line
	}()
	select {
	case line := <-got:
		if line != "data: 1\n" {
			t.Errorf("first streamed line = %q, want %q", line, "data: 1\n")
		}
	case <-time.After(2 * time.Second):
		t.Error("the first event did not reach the client before the backend finished: the reply was not flushed")
	}
	close(firstRead)
}
