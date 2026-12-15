package util

import (
	"net"
)

type Printable interface {
	toString() string
}

//func FriendlyURL(addr net.Addr) string {
//	tcpAddr, ok := addr.(*net.TCPAddr)
//	if !ok {
//		return "http://" + addr.String()
//	}
//
//	host := tcpAddr.IP.String()
//	// Replace wildcard bind addresses with a clickable local host
//	if tcpAddr.IP.IsUnspecified() {
//		host = "localhost"
//	}
//
//	return fmt.Sprintf("http://%s:%d", host, tcpAddr.Port)
//}

func FriendlyURL(addr string) string {
	return FriendlyURLWithScheme(addr, "http")
}

// FriendlyURLWithScheme builds a clickable URL using the requested scheme.
func FriendlyURLWithScheme(addr, scheme string) string {
	if scheme == "" {
		scheme = "http"
	}
	// http.Server defaults to ":http" (port 80) when Addr is empty
	if addr == "" {
		return scheme + "://localhost"
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Fallback if addr lacks a port (e.g., "localhost")
		return scheme + "://" + addr
	}

	// Empty host (":8080") or unspecified IP ("0.0.0.0", "::") -> "localhost"
	if host == "" {
		host = "localhost"
	} else if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "localhost"
	}

	return scheme + "://" + net.JoinHostPort(host, port)
}
