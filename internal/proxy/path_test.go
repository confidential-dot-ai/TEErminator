package proxy

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestOnlyPathsUnderTheBaseAreForwarded(t *testing.T) {
	const refused = ""
	cases := []struct {
		name, method, requestTarget string
		wantForwarded               string
	}{
		{"dot-dot segment", "GET", "/v1/../admin", refused},
		{"dot-dot segment at the end", "GET", "/v1/..", refused},
		{"dot segment", "GET", "/v1/./models", refused},
		{"lower-case encoded dot-dot", "GET", "/v1/%2e%2e/admin", refused},
		{"upper-case encoded dot-dot", "GET", "/v1/%2E%2E/admin", refused},
		{"half-encoded dot-dot", "GET", "/v1/.%2E/admin", refused},
		{"encoded dot", "GET", "/v1/%2e/models", refused},
		{"dot-dot with parameters", "GET", "/v1/..;x/admin", refused},
		{"encoded slash", "GET", "/v1/..%2fadmin", refused},
		{"upper-case encoded slash", "GET", "/v1/models%2Fx", refused},
		{"encoded slash next to a pipe", "GET", "/v1/a%2Fb|c", refused},
		{"backslash", "GET", `/v1/..\admin`, refused},
		{"encoded backslash", "GET", "/v1/..%5cadmin", refused},
		{"absolute form", "GET", "http://127.0.0.1/admin", refused},
		{"absolute form for another host", "GET", "http://other.example/admin", refused},
		{"asterisk", "OPTIONS", "*", refused},
		{"CONNECT to an authority", "CONNECT", "127.0.0.1:443", refused},
		{"CONNECT to a path", "CONNECT", "/v1/models", refused},
		{"plain path", "GET", "/v1/models", "/v1/models"},
		{"query", "GET", "/v1/models?limit=2&after=a%2Fb/../c", "/v1/models?limit=2&after=a%2Fb/../c"},
		{"query with a semicolon, which Go drops", "GET", "/v1/models?a=1;b=2&c=3", "/v1/models?c=3"},
		{"encoded space", "GET", "/v1/a%20b", "/v1/a%20b"},
		{"encoded letter", "GET", "/v1/%41bc", "/v1/%41bc"},
		{"dots inside a segment", "GET", "/v1/a..b/.well-known/...", "/v1/a..b/.well-known/..."},
		{"pipe, which Go percent-encodes", "GET", "/v1/a|b", "/v1/a%7Cb"},
		{"pipe, which makes Go re-encode the whole path", "GET", "/v1/a%3Bb%41|c", "/v1/a;bA%7Cc"},
		{"empty segment", "GET", "/v1//models", "/v1//models"},
		{"root", "GET", "/", "/"},
	}
	for _, base := range []struct{ name, path string }{
		{"base without a path", ""},
		{"base with a path", "/api/v2"},
	} {
		t.Run(base.name, func(t *testing.T) {
			var received requestTargetsReceived
			backend := httptest.NewServer(http.HandlerFunc(received.keep))
			defer backend.Close()
			tunnel := startTunnel(t, t.Context(), backend.URL+base.path, "stored-token")

			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					received.reset()
					status := statusOfRawRequest(t, tunnel, c.method, c.requestTarget)
					got := received.soFar()
					if c.wantForwarded == refused {
						if status < 400 || status > 499 || len(got) != 0 {
							t.Errorf("%s %s = %d, upstream received %q; want a 4xx and no request upstream", c.method, c.requestTarget, status, got)
						}
						return
					}
					if want := base.path + c.wantForwarded; status != http.StatusOK || len(got) != 1 || got[0] != want {
						t.Errorf("%s %s = %d, upstream received %q; want 200 and [%q]", c.method, c.requestTarget, status, got, want)
					}
				})
			}
		})
	}
}

type requestTargetsReceived struct {
	mu   sync.Mutex
	kept []string
}

func (a *requestTargetsReceived) keep(_ http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.kept = append(a.kept, r.RequestURI)
}

func (a *requestTargetsReceived) soFar() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.kept...)
}

func (a *requestTargetsReceived) reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.kept = nil
}

// statusOfRawRequest writes the request line itself, because an HTTP client would clean or re-encode the target.
func statusOfRawRequest(t *testing.T, tunnel *Tunnel, method, requestTarget string) int {
	t.Helper()
	conn, err := net.Dial("tcp", tunnel.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", method, requestTarget, tunnel.Addr()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}
