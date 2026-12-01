package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestIsMarkedByABrowser(t *testing.T) {
	for _, tc := range []struct {
		request string
		headers map[string]string
		want    bool
	}{
		{"a client that is not a browser", nil, false},
		{"an address typed into the browser", map[string]string{"Sec-Fetch-Site": "none"}, true},
		{"a GET from a page of the proxy's own origin, which sends no Origin", map[string]string{"Sec-Fetch-Site": "same-origin"}, true},
		{"a POST from a page of the proxy's own origin", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://127.0.0.1:8080"}, true},
		{"a POST from a page of the proxy's own origin, whose referrer policy makes Origin null", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "null"}, true},
		{"a page of another site", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://attacker.example"}, true},
		{"an image on a page of another site, which sends no Origin", map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"a page on another local port", map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "http://127.0.0.1:3000"}, true},
		{"a Sec-Fetch-Site value the proxy does not know", map[string]string{"Sec-Fetch-Site": "cross-planet"}, true},
		{"a Sec-Fetch-Site header with no value", map[string]string{"Sec-Fetch-Site": ""}, true},
		{"a WebSocket handshake that carries Origin and no Sec-Fetch-Site, from a page of the proxy's own origin", map[string]string{"Origin": "http://127.0.0.1:8080"}, true},
		{"a WebSocket handshake from a page of another site", map[string]string{"Origin": "https://attacker.example"}, true},
		{"a WebSocket handshake from an https page on the proxy's host and port", map[string]string{"Origin": "https://127.0.0.1:8080"}, true},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/models", nil)
		for name, value := range tc.headers {
			r.Header.Set(name, value)
		}
		if got := isMarkedByABrowser(r); got != tc.want {
			t.Errorf("%s: isMarkedByABrowser = %v, want %v", tc.request, got, tc.want)
		}
	}
}

func TestIsUnspecifiedOrIPv4Mapped(t *testing.T) {
	for hostHeader, want := range map[string]bool{
		"0.0.0.0:8080":            true,
		"[::]:8080":               true,
		"[::ffff:127.0.0.1]:8080": true,
		"[::ffff:7f00:1]:8080":    true,
		"127.0.0.1:8080":          false,
		"[::1]:8080":              false,
		"localhost:8080":          false,
		"192.168.1.20:8080":       false,
	} {
		if got := isUnspecifiedOrIPv4Mapped(hostHeader); got != want {
			t.Errorf("isUnspecifiedOrIPv4Mapped(%q) = %v, want %v", hostHeader, got, want)
		}
	}
}

func TestARequestMarkedByABrowserIsNotForwarded(t *testing.T) {
	var received authorizationsReceived
	backend := httptest.NewServer(http.HandlerFunc(received.keep))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")
	statusFor := func(method string, headers map[string]string) int {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+tunnel.Addr()+"/v1/models", nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	fromAPageOfAnotherSite := map[string]string{"Origin": "https://attacker.example"}
	// A page reads with GET and sends its preflight with OPTIONS, so the rule covers them as well as POST.
	for _, method := range []string{http.MethodGet, http.MethodOptions, http.MethodPost} {
		if status := statusFor(method, fromAPageOfAnotherSite); status != http.StatusForbidden {
			t.Errorf("%s from a page of attacker.example = %d, want %d", method, status, http.StatusForbidden)
		}
	}
	typedIntoABrowser := map[string]string{"Sec-Fetch-Site": "none"}
	if status := statusFor(http.MethodGet, typedIntoABrowser); status != http.StatusForbidden {
		t.Errorf("GET for an address typed into a browser = %d, want %d", status, http.StatusForbidden)
	}
	if got := received.soFar(); len(got) != 0 {
		t.Fatalf("the remote received requests from a browser with Authorization %q, want no request", got)
	}

	fromAClientThatIsNotABrowser := map[string]string{}
	if status := statusFor(http.MethodPost, fromAClientThatIsNotABrowser); status != http.StatusOK {
		t.Errorf("POST from a client that is not a browser = %d, want %d", status, http.StatusOK)
	}
	if got := received.soFar(); !slices.Equal(got, []string{"Bearer stored-token"}) {
		t.Errorf("the remote received requests from that client with Authorization %q, want one with the stored token", got)
	}
}

func TestARequestForAnUnspecifiedOrIPv4MappedAddressIsNotForwarded(t *testing.T) {
	var received authorizationsReceived
	backend := httptest.NewServer(http.HandlerFunc(received.keep))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")
	_, port, err := net.SplitHostPort(tunnel.Addr())
	if err != nil {
		t.Fatal(err)
	}

	for _, hostHeader := range []string{"0.0.0.0:" + port, "[::ffff:127.0.0.1]:" + port} {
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
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("a request for %s = %d, want %d", hostHeader, resp.StatusCode, http.StatusForbidden)
		}
	}
	if got := received.soFar(); len(got) != 0 {
		t.Errorf("the remote received requests with Authorization %q, want no request", got)
	}
}
