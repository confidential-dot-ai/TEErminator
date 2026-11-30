package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestIsIPAddressOrLocalhost(t *testing.T) {
	for hostHeader, want := range map[string]bool{
		"127.0.0.1:8080":                  true,
		"127.0.0.1":                       true,
		"[::1]:8080":                      true,
		"[::1]":                           true,
		"192.168.1.20:8080":               true,
		"localhost:8080":                  true,
		"LOCALHOST.:8080":                 true,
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
	tunnel, err := Start(context.Background(), "localhost:0", backend.URL, "stored-token")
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
	var forwarded atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		forwarded.Add(1)
	}))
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
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if status := statusFor("attacker.example:" + port); status != http.StatusForbidden {
		t.Errorf("a request for attacker.example = %d, want %d", status, http.StatusForbidden)
	}
	if n := forwarded.Load(); n != 0 {
		t.Fatalf("the remote received %d requests for attacker.example, want 0", n)
	}

	if status := statusFor("localhost:" + port); status != http.StatusOK {
		t.Errorf("a request for localhost = %d, want %d", status, http.StatusOK)
	}
	if n := forwarded.Load(); n != 1 {
		t.Errorf("the remote received %d requests for localhost, want 1", n)
	}
}
