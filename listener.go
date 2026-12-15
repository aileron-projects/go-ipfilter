package ipfilter

import (
	"net"
)

// WhitelistListener returns a new listener that wraps ln with an IP whitelist.
// Connections from IPs not allowed by the whitelist are closed immediately,
// and Accept does not return them.
// The given IP addresses must be in a form accepted by
// [net/netip.ParsePrefix] or [net/netip.ParseAddr].
// ln must not be nil.
func WhitelistListener(ln net.Listener, allow ...string) (net.Listener, error) {
	wl := NewWhitelist()
	if err := wl.Allow(allow...); err != nil {
		return nil, err
	}
	return &allowListener{
		Listener: ln,
		allowed:  wl.Allowed,
	}, nil
}

// BlacklistListener returns a new listener that wraps ln with an IP blacklist.
// Connections from IPs not allowed by the blacklist are closed immediately,
// and Accept does not return them.
// The given IP addresses must be in a form accepted by
// [net/netip.ParsePrefix] or [net/netip.ParseAddr].
// ln must not be nil.
func BlacklistListener(ln net.Listener, disallow ...string) (net.Listener, error) {
	bl := NewBlacklist()
	if err := bl.Disallow(disallow...); err != nil {
		return nil, err
	}
	return &allowListener{
		Listener: ln,
		allowed:  bl.Allowed,
	}, nil
}

// allowListener accepts connections whose remote IP is allowed by the allowed function.
// Connections from other IPs are closed and skipped.
type allowListener struct {
	net.Listener
	allowed func(host string) bool
}

// Accept waits for and returns the next allowed connection.
// Connections from disallowed IPs are closed, and Accept waits for the next one.
// Errors from the underlying listener are returned as is.
func (l *allowListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		addr := conn.RemoteAddr().String()
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr // Fall back to the raw address.
		}
		if l.allowed(host) {
			return conn, nil
		}
		_ = conn.Close() // Close and wait for the next connection.
	}
}
