package proxy

import (
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
)

// INVARIANT: the stored token goes only with a request addressed to an IP address, to localhost or to a name the operator allowed, never to another DNS name that could resolve here.
func forAllowedHostsOnly(namesTheOperatorAllowed []string, forward http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedHost(r.Host, namesTheOperatorAllowed) {
			http.Error(w, "TEErminator forwards only a request addressed to an IP address, to localhost or to a host allowed with --allow-host", http.StatusForbidden)
			return
		}
		forward.ServeHTTP(w, r)
	})
}

func isAllowedHost(hostHeader string, namesTheOperatorAllowed []string) bool {
	return isIPAddressOrLocalhost(hostHeader) || isOneOfTheNames(hostHeader, namesTheOperatorAllowed)
}

func isIPAddressOrLocalhost(hostHeader string) bool {
	host := withoutPortAndBrackets(hostHeader)
	return net.ParseIP(host) != nil || strings.EqualFold(host, "localhost")
}

// A DNS name is ASCII, so EqualFold folds nothing but the case of its letters.
func isOneOfTheNames(hostHeader string, names []string) bool {
	host := withoutPortAndBrackets(hostHeader)
	return isDNSName(host) && slices.ContainsFunc(names, func(name string) bool {
		return strings.EqualFold(name, host)
	})
}

func withoutPortAndBrackets(hostHeader string) string {
	host := hostHeader
	if withoutPort, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = withoutPort
	}
	return strings.Trim(host, "[]")
}

// ValidateAllowedHosts reports the first of names that the proxy does not take as an allowed host.
func ValidateAllowedHosts(names []string) error {
	for _, name := range names {
		if !isDNSName(name) {
			return fmt.Errorf("allowed host %q is not a DNS name such as host.docker.internal: write it without a port and without a trailing dot", name)
		}
	}
	return nil
}

func isDNSName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !isDNSLabel(label) {
			return false
		}
	}
	return true
}

// An underscore is allowed because Docker Compose service names carry one.
func isDNSLabel(label string) bool {
	if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
		return false
	}
	for _, character := range label {
		if !isASCIILetterOrDigit(character) && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func isASCIILetterOrDigit(character rune) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9'
}
