package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateListenAddress(t *testing.T) {
	for localAddr, wantLoopback := range map[string]bool{
		"127.0.0.1:8080":                  true,
		"127.0.0.2:8080":                  true,
		"[::1]:8080":                      true,
		"localhost:8080":                  true,
		"http://localhost:8080":           true,
		"0.0.0.0:8080":                    false,
		"[::]:8080":                       false,
		":8080":                           false,
		"192.168.1.20:8080":               false,
		"host.docker.internal:8080":       false,
		"localhost.attacker.example:8080": false,
		"localhost":                       false,
	} {
		err := ValidateListenAddress(localAddr, false)
		if loopback := err == nil; loopback != wantLoopback {
			t.Errorf("ValidateListenAddress(%q, false) = %v, want accepted %v", localAddr, err, wantLoopback)
		}
		if err := ValidateListenAddress(localAddr, true); err != nil {
			t.Errorf("ValidateListenAddress(%q, true) = %v, want accepted", localAddr, err)
		}
	}
}

func TestATunnelListensBeyondLoopbackOnlyWhenAllowed(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer backend.Close()
	if tunnel, err := StartWithOptions(context.Background(), "0.0.0.0:0", backend.URL, Options{}); err == nil {
		_ = tunnel.Stop()
		t.Fatal("a tunnel started on 0.0.0.0 without AllowNonLoopback")
	}
	tunnel, err := StartWithOptions(context.Background(), "0.0.0.0:0", backend.URL, Options{AllowNonLoopback: true})
	if err != nil {
		t.Fatalf("StartWithOptions on 0.0.0.0 with AllowNonLoopback = %v, want it started", err)
	}
	_ = tunnel.Stop()
}

func TestRefuseNonLoopbackListener(t *testing.T) {
	for address, wantRefused := range map[string]bool{"127.0.0.1:0": false, "0.0.0.0:0": true} {
		ln, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		if refused := refuseNonLoopbackListener(ln, false) != nil; refused != wantRefused {
			t.Errorf("refuseNonLoopbackListener(a listener on %s, false) refused = %v, want %v", ln.Addr(), refused, wantRefused)
		}
		if err := refuseNonLoopbackListener(ln, true); err != nil {
			t.Errorf("refuseNonLoopbackListener(a listener on %s, true) = %v, want nil", ln.Addr(), err)
		}
		_ = ln.Close()
	}
}
