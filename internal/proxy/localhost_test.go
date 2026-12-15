package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

func TestIsIPAddressOrLocalhost(t *testing.T) {
	for hostHeader, want := range map[string]bool{
		"127.0.0.1:8080":                  true,
		"127.0.0.1":                       true,
		"[::1]:8080":                      true,
		"[::1]":                           true,
		"192.168.1.20:8080":               true,
		"localhost:8080":                  true,
		"LOCALHOST:8080":                  true,
		"localhost.:8080":                 false,
		"127.0.0.1.:8080":                 false,
		"attacker.example:8080":           false,
		"attacker.example":                false,
		"localhost.attacker.example:8080": false,
		"127.0.0.1.attacker.example:8080": false,
		"127.1:8080":                      false,
		"":                                false,
	} {
		if got := isIPAddressOrLocalhost(hostHeader); got != want {
			t.Errorf("isIPAddressOrLocalhost(%q) = %v, want %v", hostHeader, got, want)
		}
	}
}

// A name in the local address could be answered by another machine's DNS, so it is refused like any other.
func TestTheListenHostNameIsNotForwardedEither(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer backend.Close()
	tunnel, err := StartWithOptions(context.Background(), "localhost:0", backend.URL, Options{Remote: config.Remote{Token: "stored-token", LocalKey: testLocalKey}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Stop() })
	req, err := http.NewRequest(http.MethodGet, "http://"+tunnel.Addr(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "proxy.internal"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("a request for proxy.internal = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
}

func TestARequestForAnotherHostIsNotForwarded(t *testing.T) {
	var received authorizationsReceived
	backend := httptest.NewServer(http.HandlerFunc(received.keep))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")
	_, port, err := net.SplitHostPort(tunnel.Addr())
	if err != nil {
		t.Fatal(err)
	}
	statusFor := func(hostHeader string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "http://"+tunnel.Addr()+"/v1/models", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = hostHeader
		req.Header.Set("Authorization", "Bearer "+testLocalKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for _, name := range []string{"attacker.example", "localhost."} {
		if status := statusFor(name + ":" + port); status != http.StatusForbidden {
			t.Errorf("a request for %s = %d, want %d", name, status, http.StatusForbidden)
		}
	}
	if got := received.soFar(); len(got) != 0 {
		t.Fatalf("the remote received requests for another name with Authorization %q, want no request", got)
	}

	if status := statusFor("localhost:" + port); status != http.StatusOK {
		t.Errorf("a request for localhost = %d, want %d", status, http.StatusOK)
	}
	if got := received.soFar(); !slices.Equal(got, []string{"Bearer stored-token"}) {
		t.Errorf("the remote received requests for localhost with Authorization %q, want one with the stored token", got)
	}
}

// authorizationsReceived keeps the Authorization header of each request a stand-in remote receives.
type authorizationsReceived struct {
	mu   sync.Mutex
	kept []string
}

func (a *authorizationsReceived) keep(_ http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.kept = append(a.kept, r.Header.Get("Authorization"))
}

func (a *authorizationsReceived) soFar() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.kept)
}

func TestIsAllowedHost(t *testing.T) {
	namesTheOperatorAllowed := []string{"host.docker.internal", "teerminator_proxy", "kube"}
	for hostHeader, want := range map[string]bool{
		"host.docker.internal:8080":                  true,
		"host.docker.internal":                       true,
		"HOST.Docker.Internal:8080":                  true,
		"teerminator_proxy:8080":                     true,
		"127.0.0.1:8080":                             true,
		"localhost:8080":                             true,
		"host.docker.internal.:8080":                 false,
		"x.host.docker.internal:8080":                false,
		"host.docker.internal.attacker.example:8080": false,
		"docker.internal:8080":                       false,
		"kube:8080":                                  true,
		"\u212aube:8080":                             false,
		"attacker.example:8080":                      false,
		"":                                           false,
	} {
		if got := isAllowedHost(hostHeader, namesTheOperatorAllowed); got != want {
			t.Errorf("isAllowedHost(%q) = %v, want %v", hostHeader, got, want)
		}
	}
	if isAllowedHost("host.docker.internal:8080", nil) {
		t.Error("isAllowedHost accepts host.docker.internal when the operator allowed no name")
	}
}

func TestARequestForAnAllowedHostIsForwarded(t *testing.T) {
	var received authorizationsReceived
	backend := httptest.NewServer(http.HandlerFunc(received.keep))
	defer backend.Close()
	tunnel := startTunnelOf(t, backend.URL, config.Remote{Token: "stored-token", LocalKey: testLocalKey, AllowedHosts: []string{"host.docker.internal"}})
	_, port, err := net.SplitHostPort(tunnel.Addr())
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"attacker.example", "host.docker.internal.", "x.host.docker.internal"} {
		if status := statusOf(t, tunnel, http.MethodGet, name+":"+port, nil); status != http.StatusForbidden {
			t.Errorf("a request for %s = %d, want %d", name, status, http.StatusForbidden)
		}
	}
	if got := received.soFar(); len(got) != 0 {
		t.Fatalf("the remote received requests for a name the operator did not allow with Authorization %q, want no request", got)
	}

	if status := statusOf(t, tunnel, http.MethodGet, "host.docker.internal:"+port, nil); status != http.StatusOK {
		t.Errorf("a request for the allowed host = %d, want %d", status, http.StatusOK)
	}
	if got := received.soFar(); !slices.Equal(got, []string{"Bearer stored-token"}) {
		t.Errorf("the remote received requests for the allowed host with Authorization %q, want one with the stored token", got)
	}
}

func TestValidateAllowedHosts(t *testing.T) {
	longestLabel := strings.Repeat("a", 63)
	longestName := longestLabel + "." + longestLabel + "." + longestLabel + "." + strings.Repeat("a", 61)
	for name, wantAccepted := range map[string]bool{
		"host.docker.internal":        true,
		"HOST.Docker.Internal":        true,
		"teerminator":                 true,
		"teerminator_proxy":           true,
		longestLabel:                  true,
		longestName:                   true,
		longestLabel + "a":            false,
		longestName + "a":             false,
		"":                            false,
		"host.docker.internal.":       false,
		"host.docker.internal:8080":   false,
		"http://host.docker.internal": false,
		"*.docker.internal":           false,
		"host..internal":              false,
		"-host.internal":              false,
		"host-.internal":              false,
		"host internal":               false,
		"[::1]":                       false,
		"bücher.example":              false,
	} {
		err := ValidateAllowedHosts([]string{"host.docker.internal", name})
		if accepted := err == nil; accepted != wantAccepted {
			t.Errorf("ValidateAllowedHosts(%q) = %v, want accepted %v", name, err, wantAccepted)
		}
	}
}

func TestATunnelDoesNotStartWithAnAllowanceRemoteAddRefuses(t *testing.T) {
	for edited, remote := range map[string]config.Remote{
		"allowed_hosts":   {AllowedHosts: []string{"*.docker.internal"}},
		"allowed_origins": {AllowedOrigins: []string{"null"}},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		local := listener.Addr().String()
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
		tunnel, err := StartWithOptions(context.Background(), local, "https://remote.example", Options{Remote: remote})
		if err == nil {
			_ = tunnel.Stop()
			t.Errorf("a tunnel started with %s edited to a value remote add refuses", edited)
			continue
		}
		if conn, err := net.Dial("tcp", local); err == nil {
			_ = conn.Close()
			t.Errorf("the tunnel refused to start for %s and still listens on %s", edited, local)
		}
	}
}

func startTunnelOf(t *testing.T, backendURL string, remote config.Remote) *Tunnel {
	t.Helper()
	tunnel, err := StartWithOptions(context.Background(), "127.0.0.1:0", backendURL, Options{Remote: remote})
	if err != nil {
		t.Fatalf("StartWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = tunnel.Stop() })
	return tunnel
}

// statusOf sends one request with the local key to the tunnel, addressed to hostHeader when one is given.
func statusOf(t *testing.T, tunnel *Tunnel, method, hostHeader string, headers http.Header) int {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+tunnel.Addr()+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	if hostHeader != "" {
		req.Host = hostHeader
	}
	req.Header.Set("Authorization", "Bearer "+testLocalKey)
	for name, values := range headers {
		req.Header[name] = values
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}
