package proxy

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/quic-go/quic-go/http3"
)

// startTLSEcho starts an HTTPS backend with no HTTP/3 listener that answers
// every request with the body it received.
func startTLSEcho(t *testing.T) *httptest.Server {
	t.Helper()
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(backend.Close)
	return backend
}

// startTLSTunnel starts a mode-none tunnel to backend that trusts its certificate.
func startTLSTunnel(t *testing.T, backend *httptest.Server) *Tunnel {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backend.Certificate().Raw})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	tunnel, err := StartWithOptions(ctx, "127.0.0.1:0", backend.URL, Options{
		ExtraCAs: []config.Cert{{CommonName: "backend", PEM: string(ca)}},
	})
	if err != nil {
		t.Fatalf("StartWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = tunnel.Stop() })
	return tunnel
}

func postEcho(tunnel *Tunnel, body io.Reader) (string, error) {
	resp, err := http.Post("http://"+tunnel.Addr()+"/echo", "text/plain", body)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d: %s", resp.StatusCode, got)
	}
	return string(got), nil
}

// noH3Marked reports whether the tunnel has recorded a failed HTTP/3 attempt
// to backend.
func noH3Marked(tunnel *Tunnel, backend *httptest.Server) bool {
	target, _ := url.Parse(backend.URL)
	tunnel.transport.mu.RLock()
	defer tunnel.transport.mu.RUnlock()
	return tunnel.transport.noH3[target.Host]
}

func TestFirstPOSTFallsBackWithBody(t *testing.T) {
	backend := startTLSEcho(t)
	tunnel := startTLSTunnel(t, backend)
	got, err := postEcho(tunnel, strings.NewReader("request-payload"))
	if err != nil {
		t.Fatalf("first POST: %v", err)
	}
	if got != "request-payload" {
		t.Errorf("first POST body = %q, want %q", got, "request-payload")
	}
	if !noH3Marked(tunnel, backend) {
		t.Error("a small body of known length should be buffered and tried over HTTP/3 first")
	}
}

func TestConcurrentFirstPOSTsFallBackWithBody(t *testing.T) {
	tunnel := startTLSTunnel(t, startTLSEcho(t))
	const n = 4
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			want := fmt.Sprintf("payload-%d", i)
			got, err := postEcho(tunnel, strings.NewReader(want))
			switch {
			case err != nil:
				errs <- err
			case got != want:
				errs <- fmt.Errorf("body = %q, want %q", got, want)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent first POST: %v", err)
	}
}

// onlyReader hides every method but Read, so the client cannot learn the
// body's length and sends it chunked.
type onlyReader struct{ io.Reader }

// TestUnreplayableBodySkipsHTTP3 sends bodies the transport cannot keep for a
// second attempt: they must reach the upstream whole, without an HTTP/3
// attempt that would consume them.
func TestUnreplayableBodySkipsHTTP3(t *testing.T) {
	tests := []struct {
		name string
		body func() io.Reader
		want string
	}{
		{
			name: "unknown length",
			body: func() io.Reader { return onlyReader{strings.NewReader("chunked-payload")} },
			want: "chunked-payload",
		},
		{
			name: "larger than the replay limit",
			body: func() io.Reader { return bytes.NewReader(bytes.Repeat([]byte("a"), maxReplayBody+1)) },
			want: strings.Repeat("a", maxReplayBody+1),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := startTLSEcho(t)
			tunnel := startTLSTunnel(t, backend)
			got, err := postEcho(tunnel, tt.body())
			if err != nil {
				t.Fatalf("POST: %v", err)
			}
			if got != tt.want {
				t.Errorf("upstream received %d bytes, want %d", len(got), len(tt.want))
			}
			if noH3Marked(tunnel, backend) {
				t.Error("HTTP/3 was attempted with a body that cannot be sent again")
			}
		})
	}
}

func TestWithReplayableBody(t *testing.T) {
	tests := []struct {
		name           string
		body           []byte
		contentLength  int64
		wantReplayable bool
		wantErr        bool
	}{
		{name: "at the replay limit", body: bytes.Repeat([]byte("a"), maxReplayBody), contentLength: maxReplayBody, wantReplayable: true},
		{name: "over the replay limit", body: bytes.Repeat([]byte("a"), maxReplayBody+1), contentLength: maxReplayBody + 1},
		{name: "unknown length", body: []byte("abc"), contentLength: -1},
		{name: "shorter than its length", body: []byte("abc"), contentLength: 4, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://upstream/", io.NopCloser(bytes.NewReader(tt.body)))
			req.ContentLength = tt.contentLength
			got, replayable, err := withReplayableBody(req)
			if (err != nil) != tt.wantErr {
				t.Fatalf("withReplayableBody() error = %v, want error %t", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if replayable != tt.wantReplayable {
				t.Fatalf("withReplayableBody() replayable = %t, want %t", replayable, tt.wantReplayable)
			}
			if !replayable {
				return
			}
			for range 2 {
				body, err := got.GetBody()
				if err != nil {
					t.Fatalf("GetBody() error = %v", err)
				}
				b, _ := io.ReadAll(body)
				if !bytes.Equal(b, tt.body) {
					t.Errorf("GetBody() returned %d bytes, want %d", len(b), len(tt.body))
				}
			}
		})
	}
}

// TestHTTP3FailureAfterSendIsNotRepeated serves HTTP/3 on the backend's port
// with a handler that takes each request and then resets the stream. A POST
// may have been processed, so it must not reach the upstream a second time;
// a GET falls back to TCP.
func TestHTTP3FailureAfterSendIsNotRepeated(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		header     string
		wantStatus int
		wantCount  int64
	}{
		{name: "POST", method: http.MethodPost, wantStatus: http.StatusBadGateway, wantCount: 1},
		{name: "GET", method: http.MethodGet, wantStatus: http.StatusOK, wantCount: 2},
		{name: "POST with Idempotency-Key", method: http.MethodPost, header: "Idempotency-Key", wantStatus: http.StatusOK, wantCount: 2},
		{name: "POST with X-Idempotency-Key", method: http.MethodPost, header: "X-Idempotency-Key", wantStatus: http.StatusOK, wantCount: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var count atomic.Int64
			backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				count.Add(1)
				_, _ = io.Copy(w, r.Body)
			}))
			backend.StartTLS()
			t.Cleanup(backend.Close)

			udp, err := net.ListenPacket("udp", backend.Listener.Addr().String())
			if err != nil {
				t.Fatalf("listening for HTTP/3: %v", err)
			}
			h3 := &http3.Server{
				TLSConfig: http3.ConfigureTLSConfig(backend.TLS.Clone()),
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					count.Add(1)
					panic(http.ErrAbortHandler)
				}),
			}
			go func() { _ = h3.Serve(udp) }()
			t.Cleanup(func() { _ = h3.Close(); _ = udp.Close() })

			tunnel := startTLSTunnel(t, backend)
			req, err := http.NewRequest(tt.method, "http://"+tunnel.Addr()+"/echo", strings.NewReader("payload"))
			if err != nil {
				t.Fatal(err)
			}
			if tt.header != "" {
				req.Header.Set(tt.header, "key-1")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", tt.method, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Errorf("%s status = %d, want %d", tt.method, resp.StatusCode, tt.wantStatus)
			}
			if got := count.Load(); got != tt.wantCount {
				t.Errorf("upstream received the %s %d times, want %d", tt.method, got, tt.wantCount)
			}
		})
	}
}

// TestPOSTAfterHTTP3GoesAwayFallsBack serves one request over HTTP/3, then
// shuts the HTTP/3 listener. The next POST finds the cached QUIC connection
// unusable and cannot dial a new one, so it was never sent and must fall back.
func TestPOSTAfterHTTP3GoesAwayFallsBack(t *testing.T) {
	var tcpCount atomic.Int64
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tcpCount.Add(1)
		_, _ = io.Copy(w, r.Body)
	}))
	backend.StartTLS()
	t.Cleanup(backend.Close)

	udp, err := net.ListenPacket("udp", backend.Listener.Addr().String())
	if err != nil {
		t.Fatalf("listening for HTTP/3: %v", err)
	}
	h3 := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(backend.TLS.Clone()),
		Handler:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(w, r.Body) }),
	}
	go func() { _ = h3.Serve(udp) }()

	tunnel := startTLSTunnel(t, backend)
	if got, err := postEcho(tunnel, strings.NewReader("over-h3")); err != nil || got != "over-h3" {
		t.Fatalf("POST over HTTP/3 = %q, %v; want %q", got, err, "over-h3")
	}
	if n := tcpCount.Load(); n != 0 {
		t.Fatalf("first POST reached the TCP backend %d times, want it served over HTTP/3", n)
	}
	_ = h3.Close()
	_ = udp.Close()

	got, err := postEcho(tunnel, strings.NewReader("over-tcp"))
	if err != nil {
		t.Fatalf("POST after HTTP/3 went away: %v", err)
	}
	if got != "over-tcp" {
		t.Errorf("POST after HTTP/3 went away = %q, want %q", got, "over-tcp")
	}
}
