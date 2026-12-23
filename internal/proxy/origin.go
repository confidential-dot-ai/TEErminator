package proxy

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// INVARIANT: the stored token goes with a request that carries Sec-Fetch-Site or Origin only when its Origin is one the operator allowed.
func forNonBrowsersOrAllowedOrigins(allowedOrigins []string, forward http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isUnspecifiedOrIPv4Mapped(r.Host) {
			http.Error(w, "TEErminator does not forward a request addressed to 0.0.0.0, [::] or an IPv4-mapped IPv6 address: use 127.0.0.1 or localhost", http.StatusForbidden)
			return
		}
		if isMarkedByABrowser(r) && !carriesOneAllowedOrigin(r, allowedOrigins) {
			http.Error(w, "TEErminator does not forward a request that carries Sec-Fetch-Site or Origin, as a browser's requests do, unless its Origin is allowed with --allow-origin", http.StatusForbidden)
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

func carriesOneAllowedOrigin(r *http.Request, allowedOrigins []string) bool {
	origins := r.Header.Values("Origin")
	return len(origins) == 1 && slices.Contains(allowedOrigins, origins[0])
}

// ValidateAllowedOrigins reports the first of origins that the proxy does not take as an allowed origin.
func ValidateAllowedOrigins(origins []string) error {
	for _, origin := range origins {
		if err := validateAllowedOrigin(origin); err != nil {
			return err
		}
	}
	return nil
}

func validateAllowedOrigin(origin string) error {
	parsed, err := url.Parse(origin)
	if err != nil || !hasAHostAndAPortOrNone(parsed) {
		return fmt.Errorf("allowed origin %q is not <scheme>://<host>[:<port>], such as http://localhost:3000", origin)
	}
	if parsed.Scheme == "file" {
		return fmt.Errorf("allowed origin %q is an origin of files, not of one app or site: a page loaded from a file cannot be allowed", origin)
	}
	if sent := asABrowserSendsIt(parsed); sent != origin {
		return fmt.Errorf("allowed origin %q must be written as a browser sends it: %s", origin, sent)
	}
	if parsed.Scheme == "http" && !isThisMachine(parsed.Hostname()) {
		return fmt.Errorf("allowed origin %q is plain http on another machine, which anyone on the network path can imitate: use its https origin", origin)
	}
	return nil
}

func hasAHostAndAPortOrNone(origin *url.URL) bool {
	return isHostOfAnOrigin(origin) && isPortOrNone(origin.Port())
}

func isHostOfAnOrigin(origin *url.URL) bool {
	if isWebScheme(origin.Scheme) {
		return isHostOfAWebOrigin(origin.Hostname())
	}
	return isHostOfAnAppOrigin(origin.Hostname())
}

func isWebScheme(scheme string) bool {
	return scheme == "http" || scheme == "https"
}

// A browser writes an IPv4-mapped address another way than Go does, so one is refused.
func isHostOfAWebOrigin(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return !address.Is4In6()
	}
	return isDNSName(host)
}

// A desktop app or an extension names its origin itself, such as app://- or chrome-extension://<id>.
func isHostOfAnAppOrigin(host string) bool {
	if host == "" {
		return false
	}
	for _, character := range host {
		if !isASCIILetterOrDigit(character) && character != '.' && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func isPortOrNone(port string) bool {
	if port == "" {
		return true
	}
	number, err := strconv.Atoi(port)
	return err == nil && number >= 1 && number <= 65535
}

func asABrowserSendsIt(origin *url.URL) string {
	schemeAndHost := origin.Scheme + "://" + hostAsABrowserSendsIt(origin)
	portWithoutLeadingZeros := strings.TrimLeft(origin.Port(), "0")
	if portWithoutLeadingZeros == "" || isDefaultPort(origin.Scheme, portWithoutLeadingZeros) {
		return schemeAndHost
	}
	return schemeAndHost + ":" + portWithoutLeadingZeros
}

// A browser lower-cases the host of an http or https origin and writes an IPv6 address in its short form.
func hostAsABrowserSendsIt(origin *url.URL) string {
	if !isWebScheme(origin.Scheme) {
		return origin.Hostname()
	}
	host := strings.ToLower(origin.Hostname())
	if address, err := netip.ParseAddr(host); err == nil && address.Is6() {
		return "[" + address.String() + "]"
	}
	return host
}

func isDefaultPort(scheme, port string) bool {
	return scheme == "http" && port == "80" || scheme == "https" && port == "443"
}

func isThisMachine(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.IsLoopback()
	}
	return host == "localhost"
}
