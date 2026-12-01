package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestBrowserSentItForAnotherOrigin(t *testing.T) {
	const proxyHost = "127.0.0.1:8080"
	for _, tc := range []struct {
		sender  string
		headers map[string]string
		want    bool
	}{
		{"a client that is not a browser", nil, false},
		{"an address typed into the browser", map[string]string{"Sec-Fetch-Site": "none"}, false},
		{"a page the proxy served", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://127.0.0.1:8080"}, false},
		{"a page the proxy served, whose referrer policy makes Origin null", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "null"}, false},
		{"a page of another site", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://attacker.example"}, true},
		{"an image on a page of another site, which sends no Origin", map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"a page on another local port", map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "http://127.0.0.1:3000"}, true},
		{"a Sec-Fetch-Site value the proxy does not know", map[string]string{"Sec-Fetch-Site": "cross-planet"}, true},
		{"a WebSocket handshake, which carries no Sec-Fetch-Site, from a page the proxy served", map[string]string{"Origin": "http://127.0.0.1:8080"}, false},
		{"a WebSocket handshake from a page of another site", map[string]string{"Origin": "https://attacker.example"}, true},
		{"a WebSocket handshake from an https page on the proxy's host and port", map[string]string{"Origin": "https://127.0.0.1:8080"}, true},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://"+proxyHost+"/v1/models", nil)
		for name, value := range tc.headers {
			r.Header.Set(name, value)
		}
		if got := browserSentItForAnotherOrigin(r); got != tc.want {
			t.Errorf("%s: browserSentItForAnotherOrigin = %v, want %v", tc.sender, got, tc.want)
		}
	}
}

func TestAHostInCapitalsStillMatchesItsOwnOrigin(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://LOCALHOST:8080/v1/models", nil)
	r.Header.Set("Origin", "http://localhost:8080")
	if browserSentItForAnotherOrigin(r) {
		t.Error("a WebSocket handshake for LOCALHOST:8080 from the page at http://localhost:8080 counted as another origin")
	}
}

func TestIsSpellingNoBrowserMarks(t *testing.T) {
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
		if got := isSpellingNoBrowserMarks(hostHeader); got != want {
			t.Errorf("isSpellingNoBrowserMarks(%q) = %v, want %v", hostHeader, got, want)
		}
	}
}

func TestARequestFromAPageOfAnotherOriginIsNotForwarded(t *testing.T) {
	var received authorizationsReceived
	backend := httptest.NewServer(http.HandlerFunc(received.keep))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")
	statusFor := func(method, origin string) int {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+tunnel.Addr()+"/v1/models", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// A page reads with GET and asks leave to send with OPTIONS, so the rule must hold for both.
	for _, method := range []string{http.MethodGet, http.MethodOptions, http.MethodPost} {
		if status := statusFor(method, "https://attacker.example"); status != http.StatusForbidden {
			t.Errorf("%s from a page of attacker.example = %d, want %d", method, status, http.StatusForbidden)
		}
	}
	if got := received.soFar(); len(got) != 0 {
		t.Fatalf("the remote received requests from attacker.example with Authorization %q, want no request", got)
	}

	originOfThePageTheProxyServed := "http://" + tunnel.Addr()
	if status := statusFor(http.MethodPost, originOfThePageTheProxyServed); status != http.StatusOK {
		t.Errorf("POST from a page the proxy served = %d, want %d", status, http.StatusOK)
	}
	if got := received.soFar(); !slices.Equal(got, []string{"Bearer stored-token"}) {
		t.Errorf("the remote received requests from the proxy's own page with Authorization %q, want one with the stored token", got)
	}
}

func TestARequestUnderASpellingNoBrowserMarksIsNotForwarded(t *testing.T) {
	var received authorizationsReceived
	backend := httptest.NewServer(http.HandlerFunc(received.keep))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")
	_, port, err := net.SplitHostPort(tunnel.Addr())
	if err != nil {
		t.Fatal(err)
	}

	for _, hostHeader := range []string{"0.0.0.0:" + port, "[::ffff:7f00:1]:" + port, "localhost.:" + port} {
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
