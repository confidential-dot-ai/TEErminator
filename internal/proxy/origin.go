package proxy

import (
	"net/http"
	"net/netip"
	"strings"
)

// INVARIANT: the stored token never goes with a request that a browser marks as sent for a page of another origin.
func notForPagesOfAnotherOrigin(forward http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isSpellingNoBrowserMarks(r.Host) {
			http.Error(w, "TEErminator does not forward a request addressed to 0.0.0.0, [::] or an IPv4-mapped IPv6 address: use 127.0.0.1 or localhost", http.StatusForbidden)
			return
		}
		if browserSentItForAnotherOrigin(r) {
			http.Error(w, "TEErminator does not forward a request from a web page of another origin", http.StatusForbidden)
			return
		}
		forward.ServeHTTP(w, r)
	})
}

// These spellings reach a loopback listener, and a browser sends no Sec-Fetch-Site to them.
func isSpellingNoBrowserMarks(hostHeader string) bool {
	address, err := netip.ParseAddr(withoutPortAndBrackets(hostHeader))
	return err == nil && (address.IsUnspecified() || address.Is4In6())
}

// A browser sets Sec-Fetch-Site and Origin itself and a page cannot change them; other clients send neither.
func browserSentItForAnotherOrigin(r *http.Request) bool {
	sender := r.Header.Get("Sec-Fetch-Site")
	if sender == "" {
		return originIsAnotherPage(r)
	}
	return sender != "same-origin" && sender != "none"
}

// The listener speaks plain HTTP, so a page it served has the origin http://<Host>.
func originIsAnotherPage(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return origin != "" && !strings.EqualFold(origin, "http://"+r.Host)
}
