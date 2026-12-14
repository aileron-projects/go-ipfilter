package ipfilter_test

import (
	"net/netip"
	"strconv"
	"testing"

	"github.com/aileron-projects/go-ipfilter"
	"github.com/aileron-projects/go-tester"
)

const (
	v4Zero = "0.0.0.0"
	v4Max  = "255.255.255.255"
	v6Zero = "::0"
	v6Max  = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
)

func TestWhitelist_Allowed(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		allow      []string
		allowed    []string
		disallowed []string
	}{
		{[]string{}, []string{}, []string{v4Zero, v4Max, v6Zero, v6Max}},
		{[]string{"127.0.0.1"}, []string{"127.0.0.1"}, []string{"127.0.0.2"}},
		{[]string{"127.0.0.1/32"}, []string{"127.0.0.1"}, []string{"127.0.0.2"}},
		{[]string{"::1"}, []string{"::1"}, []string{"::2"}},
		{[]string{"::1/128"}, []string{"::1"}, []string{"::2"}},
		{
			[]string{"127.0.0.0/8", "128.0.0.0/8"},
			[]string{"127.255.255.255", "128.255.255.255"},
			[]string{v4Zero, v4Max, v6Zero, v6Max, "129.0.0.0"},
		},
		{
			[]string{"127.0.0.0/8", "127.1.0.0/16"},
			[]string{"127.255.255.255"},
			[]string{v4Zero, v4Max, v6Zero, v6Max, "129.0.0.0"},
		},
		{
			[]string{"fffe::/16", "ffff::/16"},
			[]string{"fffe:ffff::", "ffff:ffff::"},
			[]string{v4Zero, v4Max, v6Zero},
		},
	}
	for i, tc := range testCases {
		t.Run("case:"+strconv.Itoa(i), func(t *testing.T) {
			l := ipfilter.NewWhitelist()
			err := l.Allow(tc.allow...)
			tester.AssertEqual(t, nil, err)
			tester.AssertEqual(t, false, l.Allowed("invalid"))
			for _, ip := range tc.allowed {
				allowed := l.Allowed(ip)
				t.Log(ip, allowed)
				tester.AssertEqual(t, true, allowed)
			}
			for _, ip := range tc.disallowed {
				allowed := l.Allowed(ip)
				t.Log(ip, allowed)
				tester.AssertEqual(t, false, allowed)
			}
		})
	}
}

func TestWhitelist_AllowPrefix(t *testing.T) {
	t.Parallel()
	wl := ipfilter.NewWhitelist()
	wl.AllowPrefix(
		netip.Prefix{}, // invalid
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("192.0.0.0/8"),
	)
	allowed := []string{"127.0.0.1", "192.255.255.255"}
	disallowed := []string{"127.0.0.2", "193.0.0.0"}
	for _, ip := range allowed {
		t.Log(ip)
		tester.AssertEqual(t, true, wl.Allowed(ip))
	}
	for _, ip := range disallowed {
		t.Log(ip)
		tester.AssertEqual(t, false, wl.Allowed(ip))
	}
}

func TestWhitelist_AllowAddr(t *testing.T) {
	t.Parallel()
	wl := ipfilter.NewWhitelist()
	wl.AllowAddr(
		netip.Addr{}, // invalid
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("192.0.0.0"),
	)
	allowed := []string{"127.0.0.1", "192.0.0.0"}
	disallowed := []string{"127.0.0.2", "192.0.0.1"}
	for _, ip := range allowed {
		t.Log(ip)
		tester.AssertEqual(t, true, wl.Allowed(ip))
	}
	for _, ip := range disallowed {
		t.Log(ip)
		tester.AssertEqual(t, false, wl.Allowed(ip))
	}
}

func TestWhitelist_AllowedAddr(t *testing.T) {
	t.Parallel()
	bl := ipfilter.NewWhitelist()
	bl.AllowAddr(netip.MustParseAddr("127.0.0.1"))
	tester.AssertEqual(t, true, bl.AllowedAddr(netip.MustParseAddr("127.0.0.1")))
	tester.AssertEqual(t, false, bl.AllowedAddr(netip.MustParseAddr("127.0.0.2")))
	tester.AssertEqual(t, false, bl.AllowedAddr(netip.Addr{}))
}

func TestBlacklist_Allowed(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		allow      []string
		disallowed []string
		allowed    []string
	}{
		{[]string{}, []string{}, []string{v4Zero, v4Max, v6Zero, v6Max}},
		{[]string{"127.0.0.1"}, []string{"127.0.0.1"}, []string{"127.0.0.2"}},
		{[]string{"127.0.0.1/32"}, []string{"127.0.0.1"}, []string{"127.0.0.2"}},
		{[]string{"::1"}, []string{"::1"}, []string{"::2"}},
		{[]string{"::1/128"}, []string{"::1"}, []string{"::2"}},
		{
			[]string{"127.0.0.0/8", "128.0.0.0/8"},
			[]string{"127.255.255.255", "128.255.255.255"},
			[]string{v4Zero, v4Max, v6Zero, v6Max, "129.0.0.0"},
		},
		{
			[]string{"127.0.0.0/8", "127.1.0.0/16"},
			[]string{"127.255.255.255"},
			[]string{v4Zero, v4Max, v6Zero, v6Max, "129.0.0.0"},
		},
		{
			[]string{"fffe::/16", "ffff::/16"},
			[]string{"fffe:ffff::", "ffff:ffff::"},
			[]string{v4Zero, v4Max, v6Zero},
		},
	}
	for i, tc := range testCases {
		t.Run("case:"+strconv.Itoa(i), func(t *testing.T) {
			l := ipfilter.NewBlacklist()
			err := l.Disallow(tc.disallowed...)
			tester.AssertEqual(t, nil, err)
			tester.AssertEqual(t, false, l.Allowed("invalid"))
			for _, ip := range tc.allowed {
				allowed := l.Allowed(ip)
				t.Log(ip, allowed)
				tester.AssertEqual(t, true, allowed)
			}
			for _, ip := range tc.disallowed {
				allowed := l.Allowed(ip)
				t.Log(ip, allowed)
				tester.AssertEqual(t, false, allowed)
			}
		})
	}
}

func TestBlacklist_DisallowPrefix(t *testing.T) {
	t.Parallel()
	bl := ipfilter.NewBlacklist()
	bl.DisallowPrefix(
		netip.Prefix{}, // invalid
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("192.0.0.0/8"),
	)
	disallowed := []string{"127.0.0.1", "192.255.255.255"}
	allowed := []string{"127.0.0.2", "193.0.0.0"}
	for _, ip := range allowed {
		t.Log(ip)
		tester.AssertEqual(t, true, bl.Allowed(ip))
	}
	for _, ip := range disallowed {
		t.Log(ip)
		tester.AssertEqual(t, false, bl.Allowed(ip))
	}
}

func TestBlacklist_DisallowAddr(t *testing.T) {
	t.Parallel()
	bl := ipfilter.NewBlacklist()
	bl.DisallowAddr(
		netip.Addr{}, // invalid
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("192.0.0.0"),
	)

	disallowed := []string{"127.0.0.1", "192.0.0.0"}
	allowed := []string{"127.0.0.2", "192.0.0.1"}
	for _, ip := range allowed {
		t.Log(ip)
		tester.AssertEqual(t, true, bl.Allowed(ip))
	}
	for _, ip := range disallowed {
		t.Log(ip)
		tester.AssertEqual(t, false, bl.Allowed(ip))
	}
}

func TestBlacklist_AllowedAddr(t *testing.T) {
	t.Parallel()
	bl := ipfilter.NewBlacklist()
	bl.DisallowAddr(netip.MustParseAddr("127.0.0.1"))
	tester.AssertEqual(t, false, bl.AllowedAddr(netip.MustParseAddr("127.0.0.1")))
	tester.AssertEqual(t, true, bl.AllowedAddr(netip.MustParseAddr("127.0.0.2")))
	tester.AssertEqual(t, false, bl.AllowedAddr(netip.Addr{}))
}

func TestWhitelist_IPv4MappedIPv6(t *testing.T) {
	t.Parallel()
	wl := ipfilter.NewWhitelist()
	tester.AssertEqual(t, nil, wl.Allow("127.0.0.1", "10.0.0.0/8", "::ffff:192.168.0.0/112"))
	wl.AllowAddr(netip.MustParseAddr("::ffff:172.16.0.1"))
	wl.AllowPrefix(netip.MustParsePrefix("::ffff:100.64.0.0/106"))

	allowed := []string{
		"127.0.0.1", "::ffff:127.0.0.1",
		"10.1.2.3", "::ffff:10.1.2.3",
		"192.168.1.1", "::ffff:192.168.1.1",
		"172.16.0.1", "::ffff:172.16.0.1",
		"100.64.0.1", "::ffff:100.127.255.255",
	}
	disallowed := []string{
		"127.0.0.2", "::ffff:127.0.0.2",
		"11.0.0.1", "::ffff:11.0.0.1",
		"192.169.0.1", "::ffff:192.169.0.1",
		"172.16.0.2", "100.128.0.0",
		"::1", "::127.0.0.1",
	}
	for _, ip := range allowed {
		t.Log(ip)
		tester.AssertEqual(t, true, wl.Allowed(ip))
		tester.AssertEqual(t, true, wl.AllowedAddr(netip.MustParseAddr(ip)))
	}
	for _, ip := range disallowed {
		t.Log(ip)
		tester.AssertEqual(t, false, wl.Allowed(ip))
		tester.AssertEqual(t, false, wl.AllowedAddr(netip.MustParseAddr(ip)))
	}
	// Addresses from netip.AddrPort, e.g. returned by a dual-stack UDP socket.
	ap := netip.MustParseAddrPort("[::ffff:10.1.2.3]:5")
	tester.AssertEqual(t, true, wl.AllowedAddr(ap.Addr()))
}

func TestBlacklist_IPv4MappedIPv6(t *testing.T) {
	t.Parallel()
	bl := ipfilter.NewBlacklist()
	tester.AssertEqual(t, nil, bl.Disallow("127.0.0.0/8", "10.0.0.0/8", "::ffff:192.168.0.0/112"))
	bl.DisallowAddr(netip.MustParseAddr("::ffff:172.16.0.1"))
	bl.DisallowPrefix(netip.MustParsePrefix("::ffff:100.64.0.0/106"))

	disallowed := []string{
		"127.0.0.1", "::ffff:127.0.0.1",
		"10.1.2.3", "::ffff:10.1.2.3",
		"192.168.1.1", "::ffff:192.168.1.1",
		"172.16.0.1", "::ffff:172.16.0.1",
		"100.64.0.1", "::ffff:100.127.255.255",
	}
	allowed := []string{
		"128.0.0.1", "::ffff:128.0.0.1",
		"11.0.0.1", "::ffff:11.0.0.1",
		"192.169.0.1", "::ffff:192.169.0.1",
		"172.16.0.2", "100.128.0.0",
		"::1", "::127.0.0.1",
	}
	for _, ip := range disallowed {
		t.Log(ip)
		tester.AssertEqual(t, false, bl.Allowed(ip))
		tester.AssertEqual(t, false, bl.AllowedAddr(netip.MustParseAddr(ip)))
	}
	for _, ip := range allowed {
		t.Log(ip)
		tester.AssertEqual(t, true, bl.Allowed(ip))
		tester.AssertEqual(t, true, bl.AllowedAddr(netip.MustParseAddr(ip)))
	}
	// Addresses from netip.AddrPort, e.g. returned by a dual-stack UDP socket.
	ap := netip.MustParseAddrPort("[::ffff:10.1.2.3]:5")
	tester.AssertEqual(t, false, bl.AllowedAddr(ap.Addr()))
}

func TestIPv4MappedIPv6_shortPrefix(t *testing.T) {
	t.Parallel()
	// Mapped prefixes shorter than 96 bits stay IPv6 prefixes.
	wl := ipfilter.NewWhitelist()
	tester.AssertEqual(t, nil, wl.Allow("::ffff:0.0.0.0/80"))
	tester.AssertEqual(t, false, wl.Allowed("10.1.2.3"))
	tester.AssertEqual(t, false, wl.Allowed("::ffff:10.1.2.3"))
	tester.AssertEqual(t, true, wl.Allowed("::fffe:0:1"))

	// A mapped prefix of exactly 96 bits is the same as "0.0.0.0/0".
	wl = ipfilter.NewWhitelist()
	tester.AssertEqual(t, nil, wl.Allow("::ffff:0.0.0.0/96"))
	tester.AssertEqual(t, true, wl.Allowed("1.2.3.4"))
	tester.AssertEqual(t, true, wl.Allowed("::ffff:1.2.3.4"))
	tester.AssertEqual(t, false, wl.Allowed("::1"))

	// "::/0" matches IPv6 only, so mapped addresses are not matched.
	wl = ipfilter.NewWhitelist()
	tester.AssertEqual(t, nil, wl.Allow("::/0"))
	tester.AssertEqual(t, false, wl.Allowed("::ffff:10.1.2.3"))
	tester.AssertEqual(t, true, wl.Allowed("::1"))
}
