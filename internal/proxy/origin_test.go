package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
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
		{"an image on a page of another site, which sends no Origin", map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"a Sec-Fetch-Site header with no value", map[string]string{"Sec-Fetch-Site": ""}, true},
		{"a WebSocket handshake that carries Origin and no Sec-Fetch-Site, from a page of the proxy's own origin", map[string]string{"Origin": "http://127.0.0.1:8080"}, true},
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
		req.Header.Set("Authorization", "Bearer "+testLocalKey)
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

func TestCarriesOneAllowedOrigin(t *testing.T) {
	allowedOrigins := []string{"http://localhost:3000", "https://chat.example"}
	for _, tc := range []struct {
		request string
		headers http.Header
		want    bool
	}{
		{"a fetch from a page of an allowed origin", http.Header{"Origin": {"http://localhost:3000"}, "Sec-Fetch-Site": {"same-site"}}, true},
		{"a WebSocket handshake from a page of an allowed origin, which carries no Sec-Fetch-Site", http.Header{"Origin": {"https://chat.example"}}, true},
		{"a page of another origin", http.Header{"Origin": {"https://attacker.example"}}, false},
		{"another port of an allowed origin's host", http.Header{"Origin": {"http://localhost:3001"}}, false},
		{"another scheme of an allowed origin's host", http.Header{"Origin": {"http://chat.example"}}, false},
		{"an origin that starts with an allowed one", http.Header{"Origin": {"https://chat.example.attacker.example"}}, false},
		{"an allowed origin in capitals", http.Header{"Origin": {"HTTP://LOCALHOST:3000"}}, false},
		{"an allowed origin with its default port", http.Header{"Origin": {"https://chat.example:443"}}, false},
		{"an allowed origin with a trailing slash", http.Header{"Origin": {"https://chat.example/"}}, false},
		{"a page with no origin of its own, such as a file", http.Header{"Origin": {"null"}}, false},
		{"an Origin header with no value", http.Header{"Origin": {""}}, false},
		{"an allowed origin beside another origin", http.Header{"Origin": {"http://localhost:3000", "https://attacker.example"}}, false},
		{"an image on a page of an allowed origin, which carries no Origin", http.Header{"Sec-Fetch-Site": {"cross-site"}}, false},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/models", nil)
		r.Header = tc.headers
		if got := carriesOneAllowedOrigin(r, allowedOrigins); got != tc.want {
			t.Errorf("%s: carriesOneAllowedOrigin = %v, want %v", tc.request, got, tc.want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/models", nil)
	r.Header.Set("Origin", "http://localhost:3000")
	if carriesOneAllowedOrigin(r, nil) {
		t.Error("carriesOneAllowedOrigin accepts an origin when the operator allowed none")
	}
}

func TestARequestFromAnAllowedOriginIsForwarded(t *testing.T) {
	var received authorizationsReceived
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		received.keep(w, r)
	}))
	defer backend.Close()
	tunnel := startTunnelOf(t, backend.URL, config.Remote{Token: "stored-token", LocalKey: testLocalKey, AllowedOrigins: []string{"http://localhost:3000"}})
	_, port, err := net.SplitHostPort(tunnel.Addr())
	if err != nil {
		t.Fatal(err)
	}
	fromAnAllowedPage := http.Header{"Origin": {"http://localhost:3000"}, "Sec-Fetch-Site": {"cross-site"}}

	for request, refused := range map[string]int{
		"a page of another origin":                          statusOf(t, tunnel, http.MethodPost, "", http.Header{"Origin": {"https://attacker.example"}, "Sec-Fetch-Site": {"cross-site"}}),
		"an image on an allowed page":                       statusOf(t, tunnel, http.MethodGet, "", http.Header{"Sec-Fetch-Site": {"cross-site"}}),
		"an allowed page that calls 0.0.0.0":                statusOf(t, tunnel, http.MethodPost, "0.0.0.0:"+port, fromAnAllowedPage),
		"an allowed page that calls an IPv4-mapped address": statusOf(t, tunnel, http.MethodPost, "[::ffff:127.0.0.1]:"+port, fromAnAllowedPage),
		"an allowed page that calls another name":           statusOf(t, tunnel, http.MethodPost, "attacker.example:"+port, fromAnAllowedPage),
	} {
		if refused != http.StatusForbidden {
			t.Errorf("%s = %d, want %d", request, refused, http.StatusForbidden)
		}
	}
	if got := received.soFar(); len(got) != 0 {
		t.Fatalf("the remote received requests the origin allowance does not cover with Authorization %q, want no request", got)
	}

	// A page sends its preflight with OPTIONS and no credential before a POST, and reads with GET.
	for _, method := range []string{http.MethodOptions, http.MethodPost, http.MethodGet} {
		req, err := http.NewRequest(method, "http://"+tunnel.Addr()+"/v1/models", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = fromAnAllowedPage.Clone()
		if method == http.MethodOptions {
			req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		} else {
			req.Header.Set("Authorization", "Bearer "+testLocalKey)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s from a page of the allowed origin = %d, want %d", method, resp.StatusCode, http.StatusOK)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
			t.Errorf("%s from a page of the allowed origin came back with Access-Control-Allow-Origin %q, want the remote's %q", method, got, "*")
		}
	}
	wantToken := []string{"", "Bearer stored-token", "Bearer stored-token"}
	if got := received.soFar(); !slices.Equal(got, wantToken) {
		t.Errorf("the remote received requests from the allowed origin with Authorization %q, want the preflight without a token and two with the stored token", got)
	}
}

func TestValidateAllowedOrigins(t *testing.T) {
	for origin, wantAccepted := range map[string]bool{
		"http://localhost:3000":     true,
		"http://localhost":          true,
		"http://127.0.0.1:8081":     true,
		"http://[::1]:8080":         true,
		"https://chat.example":      true,
		"https://chat.example:8443": true,
		"https://192.168.1.5:3000":  true,
		"app://obsidian.md":         true,
		"app://-":                   true,
		"tauri://localhost":         true,
		"chrome-extension://abcdefghijklmnopabcdefghijklmnop":         true,
		"safari-web-extension://4B2DBA5A-7C1D-4E9F-8A3B-0D6E5F2C1A9B": true,

		"":                               false,
		"null":                           false,
		"*":                              false,
		"file://":                        false,
		"file://server":                  false,
		"http://[::ffff:127.0.0.1]:3000": false,
		"https://[::ffff:102:304]":       false,
		"app://":                         false,
		"localhost:3000":                 false,
		"//localhost:3000":               false,
		"https://*.chat.example":         false,
		"app://*":                        false,
		"https://chat.example.":          false,
		"https://[fe80::1%25eth0]":       false,

		"http://localhost:3000/":        false,
		"http://localhost:3000/chat":    false,
		"http://localhost:3000?q=1":     false,
		"http://localhost:3000#top":     false,
		"http://user@localhost:3000":    false,
		"app://obsidian.md/":            false,
		"http://localhost:80":           false,
		"https://chat.example:443":      false,
		"http://localhost:":             false,
		"http://localhost:03000":        false,
		"http://localhost:0":            false,
		"https://chat.example:65536":    false,
		"HTTP://localhost:3000":         false,
		"APP://obsidian.md":             false,
		"http://LOCALHOST:3000":         false,
		"https://CHAT.example":          false,
		"http://[0:0:0:0:0:0:0:1]:8080": false,

		"http://chat.example":               false,
		"http://192.168.1.5:3000":           false,
		"http://localhost.attacker.example": false,
		"http://notlocalhost":               false,
		"http://app.localhost:5173":         false,
	} {
		err := ValidateAllowedOrigins([]string{"http://localhost:3000", origin})
		if accepted := err == nil; accepted != wantAccepted {
			t.Errorf("ValidateAllowedOrigins(%q) = %v, want accepted %v", origin, err, wantAccepted)
		}
	}
}

func TestAnOriginWrittenAnotherWayIsRefusedWithTheWayABrowserSendsIt(t *testing.T) {
	for written, sent := range map[string]string{
		"HTTP://LocalHost:80/":          "http://localhost",
		"https://Chat.Example:8443/app": "https://chat.example:8443",
		"http://[0:0:0:0:0:0:0:1]:8080": "http://[::1]:8080",
	} {
		err := ValidateAllowedOrigins([]string{written})
		if err == nil || !strings.HasSuffix(err.Error(), ": "+sent) {
			t.Errorf("ValidateAllowedOrigins(%q) = %v, want an error that ends with %q", written, err, sent)
		}
	}
}
