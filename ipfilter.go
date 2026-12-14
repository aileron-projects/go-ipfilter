package ipfilter

import (
	"net/netip"
	"strings"
)

// addrList is a list of IPv4 and IPv6 addresses.
type addrList struct {
	ipV4 *rootNode
	ipV6 *rootNode
}

// add adds addresses to the list.
// Addresses containing "/" are parsed with [net/netip.ParsePrefix],
// and others with [net/netip.ParseAddr].
// If an address fails to parse, add returns the error immediately
// without processing the remaining addresses.
// In CIDR notation, "/0" matches all IPs of that family, and "<IPv4>/32"
// or "<IPv6>/128" matches only the specified IP.
func (l *addrList) add(addrs ...string) error {
	for _, addr := range addrs {
		if strings.Contains(addr, "/") {
			pf, err := netip.ParsePrefix(addr)
			if err != nil {
				return err
			}
			l.addPrefix(pf)
		} else {
			ad, err := netip.ParseAddr(addr)
			if err != nil {
				return err
			}
			l.addAddr(ad)
		}
	}
	return nil
}

// addPrefix adds IPv4 and IPv6 prefixes.
// Invalid prefixes (neither IPv4 nor IPv6) are ignored.
// IPv4-mapped IPv6 prefixes with 96 bits or more, such as "::ffff:10.0.0.0/104",
// are added as the equivalent IPv4 prefixes, such as "10.0.0.0/8".
func (l *addrList) addPrefix(pfs ...netip.Prefix) {
	for _, pf := range pfs {
		addr := pf.Addr()
		if addr.Is4In6() && pf.Bits() >= 96 {
			addr = addr.Unmap()
			pf = netip.PrefixFrom(addr, pf.Bits()-96)
		}
		switch {
		case addr.Is4():
			v4 := addr.As4()
			l.ipV4.add(pf.Bits(), v4[:])
		case addr.Is6():
			v6 := addr.As16()
			l.ipV6.add(pf.Bits(), v6[:])
		default:
			continue // Ignore invalid ones.
		}
	}
}

// addAddr adds IPv4 and IPv6 addresses.
// Invalid addresses (neither IPv4 nor IPv6) are ignored.
// IPv4-mapped IPv6 addresses are added as IPv4 addresses.
func (l *addrList) addAddr(addrs ...netip.Addr) {
	for _, addr := range addrs {
		addr = addr.Unmap()
		switch {
		case addr.Is4():
			v4 := addr.As4()
			l.ipV4.add(32, v4[:])
		case addr.Is6():
			v6 := addr.As16()
			l.ipV6.add(128, v6[:])
		default:
			continue // Ignore invalid ones.
		}
	}
}

// NewWhitelist returns a new instance of [Whitelist].
// [Whitelist] checks IPv4 and IPv6 addresses against the whitelist.
func NewWhitelist() *Whitelist {
	return &Whitelist{
		whitelist: &addrList{
			ipV4: &rootNode{},
			ipV6: &rootNode{},
		},
	}
}

// Whitelist is the IP whitelist.
type Whitelist struct {
	whitelist *addrList
}

// Allow adds addresses to the whitelist.
// Addresses containing "/" are parsed with [net/netip.ParsePrefix],
// and others with [net/netip.ParseAddr].
// If an address fails to parse, Allow returns the error immediately
// without processing the remaining addresses.
// In CIDR notation, "/0" matches all IPs of that family, and "<IPv4>/32"
// or "<IPv6>/128" matches only the specified IP.
// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are added as IPv4 addresses.
// IPv4-mapped IPv6 prefixes with 96 bits or more are added as IPv4 prefixes.
func (wl *Whitelist) Allow(addrs ...string) error {
	return wl.whitelist.add(addrs...)
}

// AllowPrefix adds IPv4 and IPv6 prefixes to the whitelist.
// Invalid prefixes (neither IPv4 nor IPv6) are ignored.
// IPv4-mapped IPv6 prefixes with 96 bits or more, such as "::ffff:10.0.0.0/104",
// are added as the equivalent IPv4 prefixes, such as "10.0.0.0/8".
func (wl *Whitelist) AllowPrefix(addrs ...netip.Prefix) {
	wl.whitelist.addPrefix(addrs...)
}

// AllowAddr adds IPv4 and IPv6 addresses to the whitelist.
// Invalid addresses (neither IPv4 nor IPv6) are ignored.
// IPv4-mapped IPv6 addresses are added as IPv4 addresses.
func (wl *Whitelist) AllowAddr(addrs ...netip.Addr) {
	wl.whitelist.addAddr(addrs...)
}

// Allowed reports whether ip is allowed by the whitelist.
// Both IPv4 and IPv6 are accepted. Invalid IPs are not allowed.
func (wl *Whitelist) Allowed(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return wl.AllowedAddr(addr)
}

// AllowedAddr reports whether addr is allowed by the whitelist.
// Both IPv4 and IPv6 are accepted.
// IPv4-mapped IPv6 addresses are checked as IPv4 addresses.
func (wl *Whitelist) AllowedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	switch {
	case addr.Is4():
		v4 := addr.As4()
		return wl.whitelist.ipV4.contains(v4[:])
	case addr.Is6():
		v6 := addr.As16()
		return wl.whitelist.ipV6.contains(v6[:])
	}
	return false
}

// NewBlacklist returns a new instance of [Blacklist].
// [Blacklist] checks IPv4 and IPv6 addresses against the blacklist.
func NewBlacklist() *Blacklist {
	return &Blacklist{
		blacklist: &addrList{
			ipV4: &rootNode{},
			ipV6: &rootNode{},
		},
	}
}

// Blacklist is the IP blacklist.
type Blacklist struct {
	blacklist *addrList
}

// Disallow adds addresses to the blacklist.
// Addresses containing "/" are parsed with [net/netip.ParsePrefix],
// and others with [net/netip.ParseAddr].
// If an address fails to parse, Disallow returns the error immediately
// without processing the remaining addresses.
// In CIDR notation, "/0" matches all IPs of that family, and "<IPv4>/32"
// or "<IPv6>/128" matches only the specified IP.
// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are added as IPv4 addresses.
// IPv4-mapped IPv6 prefixes with 96 bits or more are added as IPv4 prefixes.
func (bl *Blacklist) Disallow(addrs ...string) error {
	return bl.blacklist.add(addrs...)
}

// DisallowPrefix adds IPv4 and IPv6 prefixes to the blacklist.
// Invalid prefixes (neither IPv4 nor IPv6) are ignored.
// IPv4-mapped IPv6 prefixes with 96 bits or more, such as "::ffff:10.0.0.0/104",
// are added as the equivalent IPv4 prefixes, such as "10.0.0.0/8".
func (bl *Blacklist) DisallowPrefix(addrs ...netip.Prefix) {
	bl.blacklist.addPrefix(addrs...)
}

// DisallowAddr adds IPv4 and IPv6 addresses to the blacklist.
// Invalid addresses (neither IPv4 nor IPv6) are ignored.
// IPv4-mapped IPv6 addresses are added as IPv4 addresses.
func (bl *Blacklist) DisallowAddr(addrs ...netip.Addr) {
	bl.blacklist.addAddr(addrs...)
}

// Allowed reports whether ip is allowed by the blacklist.
// Both IPv4 and IPv6 are accepted. Invalid IPs are not allowed.
func (bl *Blacklist) Allowed(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return bl.AllowedAddr(addr)
}

// AllowedAddr reports whether addr is allowed by the blacklist.
// Both IPv4 and IPv6 are accepted.
// IPv4-mapped IPv6 addresses are checked as IPv4 addresses.
func (bl *Blacklist) AllowedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	switch {
	case addr.Is4():
		v4 := addr.As4()
		return !bl.blacklist.ipV4.contains(v4[:])
	case addr.Is6():
		v6 := addr.As16()
		return !bl.blacklist.ipV6.contains(v6[:])
	}
	return false
}
