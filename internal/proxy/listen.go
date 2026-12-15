package proxy

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// ValidateListenAddress refuses a local address that is not on loopback unless allowNonLoopback is set: every machine that can reach the address can use the proxy.
func ValidateListenAddress(localAddr string, allowNonLoopback bool) error {
	if allowNonLoopback || isLoopbackListenAddress(hostPortOf(localAddr)) {
		return nil
	}
	return fmt.Errorf("local address %q is not a loopback address, so every machine that can reach it could use this proxy: listen on 127.0.0.1, [::1] or localhost, or pass --allow-non-loopback", localAddr)
}

// hostPortOf takes a local address written as a URL, such as http://localhost:8081, or as host:port.
func hostPortOf(localAddr string) string {
	if parsed, err := url.Parse(localAddr); err == nil && parsed.Host != "" {
		return parsed.Host
	}
	return localAddr
}

// refuseNonLoopbackListener checks the address ln is bound to, since a name such as localhost can resolve to an address that is not on loopback.
func refuseNonLoopbackListener(ln net.Listener, allowNonLoopback bool) error {
	if address, ok := ln.Addr().(*net.TCPAddr); allowNonLoopback || ok && address.IP.IsLoopback() {
		return nil
	}
	return fmt.Errorf("the proxy is bound to %s, which is not a loopback address: pass --allow-non-loopback to listen there", ln.Addr())
}

func isLoopbackListenAddress(hostPort string) bool {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}
