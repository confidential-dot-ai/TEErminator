package proxy

import (
	"net/http"
	"net/netip"
)

// INVARIANT: the stored token never goes with a request that carries Sec-Fetch-Site or Origin.
func forRequestsNoBrowserMarked(forward http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isUnspecifiedOrIPv4Mapped(r.Host) {
			http.Error(w, "TEErminator does not forward a request addressed to 0.0.0.0, [::] or an IPv4-mapped IPv6 address: use 127.0.0.1 or localhost", http.StatusForbidden)
			return
		}
		if isMarkedByABrowser(r) {
			http.Error(w, "TEErminator does not forward a request that carries Sec-Fetch-Site or Origin, as a browser's requests do", http.StatusForbidden)
			return
		}
		forward.ServeHTTP(w, r)
	})
}

// These addresses reach a loopback listener, and a browser sends no Sec-Fetch-Site to them.
func isUnspecifiedOrIPv4Mapped(hostHeader string) bool {
	address, err := netip.ParseAddr(withoutPortAndBrackets(hostHeader))
	return err == nil && (address.IsUnspecified() || address.Is4In6())
}

// A browser sets Sec-Fetch-Site and Origin itself, and a page cannot change or remove them.
func isMarkedByABrowser(r *http.Request) bool {
	return carries(r, "Sec-Fetch-Site") || carries(r, "Origin")
}

func carries(r *http.Request, header string) bool {
	return len(r.Header.Values(header)) > 0
}
