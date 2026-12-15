package proxy

import (
	"net"
	"net/http"
	"strings"
)

// INVARIANT: the stored token goes only with a request addressed to this machine, never to a DNS name that could resolve here.
func forThisMachineOnly(forward http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isIPAddressOrLocalhost(r.Host) {
			http.Error(w, "TEErminator forwards only a request addressed to an IP address or to localhost", http.StatusForbidden)
			return
		}
		forward.ServeHTTP(w, r)
	})
}

func isIPAddressOrLocalhost(hostHeader string) bool {
	host := withoutPortAndBrackets(hostHeader)
	return net.ParseIP(host) != nil || strings.EqualFold(host, "localhost")
}

// withoutPortAndBrackets also drops the dot that ends a fully qualified name.
func withoutPortAndBrackets(hostHeader string) string {
	host := hostHeader
	if withoutPort, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = withoutPort
	}
	return strings.TrimSuffix(strings.Trim(host, "[]"), ".")
}
