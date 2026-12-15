package ipfilter_test

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/aileron-projects/go-ipfilter"
	"github.com/aileron-projects/go-tester"
)

type testConn struct {
	net.Conn
	remote     net.Addr
	closeErr   error
	closeCount int
}

func (c *testConn) Close() error {
	c.closeCount++
	return c.closeErr
}

func (c *testConn) RemoteAddr() net.Addr {
	return c.remote
}

// testListener returns connections from remotes in order.
// After all remotes are used, it returns err.
type testListener struct {
	net.Listener
	remotes  []net.Addr
	err      error       // Error returned after all remotes are used.
	closeErr error       // Error returned by Close of the connections.
	conns    []*testConn // All connections returned by Accept.
}

func (l *testListener) Accept() (net.Conn, error) {
	if len(l.remotes) == 0 {
		return nil, l.err
	}
	c := &testConn{remote: l.remotes[0], closeErr: l.closeErr}
	l.remotes = l.remotes[1:]
	l.conns = append(l.conns, c)
	return c, nil
}

// testAddr is a [net.Addr] that returns the given string as is.
type testAddr string

func (a testAddr) Network() string { return "test" }
func (a testAddr) String() string  { return string(a) }

func tcpAddr(ip string) net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(ip), Port: 80}
}

// acceptCase is a connection from remote and whether it should be accepted.
type acceptCase struct {
	remote   net.Addr
	accepted bool
}

// listenerTestCase is a test case for the listeners.
type listenerTestCase struct {
	name     string
	conns    []acceptCase
	err      error // Error returned by the inner listener after all conns.
	closeErr error // Error returned by Close of the inner connections.
}

// newTestListener returns a testListener that returns the connections of tc.
func newTestListener(tc listenerTestCase) *testListener {
	var remotes []net.Addr
	for _, c := range tc.conns {
		remotes = append(remotes, c.remote)
	}
	return &testListener{remotes: remotes, err: tc.err, closeErr: tc.closeErr}
}

// assertAccept calls ln.Accept until it returns an error, and checks that
//   - Accept returns the accepted connections of tc in order,
//   - Accept returns the error of the inner listener with a nil connection,
//   - all connections of tc are read from the inner listener,
//   - rejected connections are closed exactly once,
//   - accepted connections are not closed.
func assertAccept(t *testing.T, inner *testListener, ln net.Listener, tc listenerTestCase) {
	t.Helper()

	var got []net.Conn
	for {
		conn, err := ln.Accept()
		if err != nil {
			tester.AssertEqual(t, nil, conn)
			tester.AssertEqual(t, true, errors.Is(err, tc.err))
			break
		}
		got = append(got, conn)
	}

	if !tester.AssertEqual(t, len(tc.conns), len(inner.conns)) {
		return
	}
	var want []net.Conn
	for i, c := range inner.conns {
		t.Log(i, c.remote, tc.conns[i].accepted)
		if tc.conns[i].accepted {
			want = append(want, c)
			tester.AssertEqual(t, 0, c.closeCount)
		} else {
			tester.AssertEqual(t, 1, c.closeCount)
		}
	}
	if !tester.AssertEqual(t, len(want), len(got)) {
		return
	}
	for i := range want {
		tester.AssertEqual(t, want[i], got[i])
	}
}

func TestWhitelistListener_new(t *testing.T) {
	t.Parallel()
	t.Run("ip", func(t *testing.T) {
		_, err := ipfilter.WhitelistListener(nil, "127.0.0.1")
		tester.AssertEqual(t, true, err == nil)
	})
	t.Run("prefix", func(t *testing.T) {
		_, err := ipfilter.WhitelistListener(nil, "127.0.0.1/32")
		tester.AssertEqual(t, true, err == nil)
	})
	t.Run("error ip", func(t *testing.T) {
		_, err := ipfilter.WhitelistListener(nil, "127.0.0.?")
		tester.AssertEqual(t, true, err != nil)
	})
	t.Run("error prefix", func(t *testing.T) {
		_, err := ipfilter.WhitelistListener(nil, "127.0.0.?/8")
		tester.AssertEqual(t, true, err != nil)
	})
}

func TestBlacklistListener_new(t *testing.T) {
	t.Parallel()
	t.Run("ip", func(t *testing.T) {
		_, err := ipfilter.BlacklistListener(nil, "127.0.0.1")
		tester.AssertEqual(t, true, err == nil)
	})
	t.Run("prefix", func(t *testing.T) {
		_, err := ipfilter.BlacklistListener(nil, "127.0.0.1/32")
		tester.AssertEqual(t, true, err == nil)
	})
	t.Run("error ip", func(t *testing.T) {
		_, err := ipfilter.BlacklistListener(nil, "127.0.0.?")
		tester.AssertEqual(t, true, err != nil)
	})
	t.Run("error prefix", func(t *testing.T) {
		_, err := ipfilter.BlacklistListener(nil, "127.0.0.?/8")
		tester.AssertEqual(t, true, err != nil)
	})
}

// The listeners in the tests below use the list
// "127.0.0.0/24", "192.168.0.0/16", "::1" and "fe80::/10".
// Connections from non-IP addresses are always rejected.

func TestWhitelistListener(t *testing.T) {
	t.Parallel()
	errAccept := errors.New("accept failed")
	testCases := []listenerTestCase{
		{name: "no conn", err: io.EOF},
		{name: "no conn with error", err: errAccept},
		{name: "ipv4 in list", err: io.EOF, conns: []acceptCase{
			{tcpAddr("127.0.0.1"), true},
		}},
		{name: "ipv4 not in list", err: io.EOF, conns: []acceptCase{
			{tcpAddr("10.0.0.1"), false},
		}},
		{name: "ipv4 boundaries", err: io.EOF, conns: []acceptCase{
			{tcpAddr("126.255.255.255"), false},
			{tcpAddr("127.0.0.0"), true},
			{tcpAddr("127.0.0.255"), true},
			{tcpAddr("127.0.1.0"), false},
			{tcpAddr("192.167.255.255"), false},
			{tcpAddr("192.168.0.0"), true},
			{tcpAddr("192.168.255.255"), true},
			{tcpAddr("192.169.0.0"), false},
		}},
		{name: "ipv6", err: io.EOF, conns: []acceptCase{
			{tcpAddr("::1"), true},
			{tcpAddr("::2"), false},
			{tcpAddr("fe80::1"), true},
			{tcpAddr("fec0::1"), false},
		}},
		{name: "ipv6 with zone", err: io.EOF, conns: []acceptCase{
			{&net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 80, Zone: "eth0"}, true},
			{&net.TCPAddr{IP: net.ParseIP("fec0::1"), Port: 80, Zone: "eth0"}, false},
		}},
		{name: "ipv4-mapped ipv6", err: io.EOF, conns: []acceptCase{
			{testAddr("[::ffff:127.0.0.1]:80"), true},
			{testAddr("[::ffff:10.0.0.1]:80"), false},
			{testAddr("::ffff:192.168.0.1"), true},
			{testAddr("::ffff:192.169.0.1"), false},
			{tcpAddr("::ffff:127.0.0.1"), true},
			{tcpAddr("::ffff:10.0.0.1"), false},
		}},
		{name: "address without port", err: io.EOF, conns: []acceptCase{
			{testAddr("127.0.0.1"), true},
			{testAddr("10.0.0.1"), false},
			{testAddr("::1"), true},
			{testAddr("::2"), false},
		}},
		{name: "non-ip address", err: io.EOF, conns: []acceptCase{
			{&net.UnixAddr{Name: "@example", Net: "unix"}, false},
			{&net.UnixAddr{Name: "", Net: "unix"}, false},
			{testAddr("invalid:80"), false},
			{testAddr(""), false},
		}},
		{name: "accepted and rejected in turn", err: io.EOF, conns: []acceptCase{
			{tcpAddr("127.0.0.1"), true},
			{tcpAddr("10.0.0.1"), false},
			{tcpAddr("10.0.0.2"), false},
			{tcpAddr("10.0.0.3"), false},
			{tcpAddr("127.0.0.2"), true},
			{&net.UnixAddr{Name: "@example", Net: "unix"}, false},
			{tcpAddr("127.0.0.3"), true},
		}},
		{name: "error after conns", err: errAccept, conns: []acceptCase{
			{tcpAddr("127.0.0.1"), true},
			{tcpAddr("10.0.0.1"), false},
		}},
		{name: "close error is ignored", err: io.EOF, closeErr: errors.New("close failed"), conns: []acceptCase{
			{tcpAddr("127.0.0.1"), true},
			{tcpAddr("10.0.0.1"), false},
			{tcpAddr("127.0.0.2"), true},
			{tcpAddr("10.0.0.2"), false},
		}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			inner := newTestListener(tc)
			ln, err := ipfilter.WhitelistListener(inner, "127.0.0.0/24", "192.168.0.0/16", "::1", "fe80::/10")
			tester.AssertEqual(t, nil, err)
			assertAccept(t, inner, ln, tc)
		})
	}
}

func TestBlacklistListener(t *testing.T) {
	t.Parallel()
	errAccept := errors.New("accept failed")
	testCases := []listenerTestCase{
		{name: "no conn", err: io.EOF},
		{name: "no conn with error", err: errAccept},
		{name: "ipv4 in list", err: io.EOF, conns: []acceptCase{
			{tcpAddr("127.0.0.1"), false},
		}},
		{name: "ipv4 not in list", err: io.EOF, conns: []acceptCase{
			{tcpAddr("10.0.0.1"), true},
		}},
		{name: "ipv4 boundaries", err: io.EOF, conns: []acceptCase{
			{tcpAddr("126.255.255.255"), true},
			{tcpAddr("127.0.0.0"), false},
			{tcpAddr("127.0.0.255"), false},
			{tcpAddr("127.0.1.0"), true},
			{tcpAddr("192.167.255.255"), true},
			{tcpAddr("192.168.0.0"), false},
			{tcpAddr("192.168.255.255"), false},
			{tcpAddr("192.169.0.0"), true},
		}},
		{name: "ipv6", err: io.EOF, conns: []acceptCase{
			{tcpAddr("::1"), false},
			{tcpAddr("::2"), true},
			{tcpAddr("fe80::1"), false},
			{tcpAddr("fec0::1"), true},
		}},
		{name: "ipv6 with zone", err: io.EOF, conns: []acceptCase{
			{&net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 80, Zone: "eth0"}, false},
			{&net.TCPAddr{IP: net.ParseIP("fec0::1"), Port: 80, Zone: "eth0"}, true},
		}},
		{name: "ipv4-mapped ipv6", err: io.EOF, conns: []acceptCase{
			{testAddr("[::ffff:127.0.0.1]:80"), false},
			{testAddr("[::ffff:10.0.0.1]:80"), true},
			{testAddr("::ffff:192.168.0.1"), false},
			{testAddr("::ffff:192.169.0.1"), true},
			{tcpAddr("::ffff:127.0.0.1"), false},
			{tcpAddr("::ffff:10.0.0.1"), true},
		}},
		{name: "address without port", err: io.EOF, conns: []acceptCase{
			{testAddr("127.0.0.1"), false},
			{testAddr("10.0.0.1"), true},
			{testAddr("::1"), false},
			{testAddr("::2"), true},
		}},
		{name: "non-ip address", err: io.EOF, conns: []acceptCase{
			{&net.UnixAddr{Name: "@example", Net: "unix"}, false},
			{&net.UnixAddr{Name: "", Net: "unix"}, false},
			{testAddr("invalid:80"), false},
			{testAddr(""), false},
		}},
		{name: "accepted and rejected in turn", err: io.EOF, conns: []acceptCase{
			{tcpAddr("127.0.0.1"), false},
			{tcpAddr("10.0.0.1"), true},
			{tcpAddr("10.0.0.2"), true},
			{tcpAddr("10.0.0.3"), true},
			{tcpAddr("127.0.0.2"), false},
			{&net.UnixAddr{Name: "@example", Net: "unix"}, false},
			{tcpAddr("127.0.0.3"), false},
		}},
		{name: "error after conns", err: errAccept, conns: []acceptCase{
			{tcpAddr("127.0.0.1"), false},
			{tcpAddr("10.0.0.1"), true},
		}},
		{name: "close error is ignored", err: io.EOF, closeErr: errors.New("close failed"), conns: []acceptCase{
			{tcpAddr("127.0.0.1"), false},
			{tcpAddr("10.0.0.1"), true},
			{tcpAddr("127.0.0.2"), false},
			{tcpAddr("10.0.0.2"), true},
		}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			inner := newTestListener(tc)
			ln, err := ipfilter.BlacklistListener(inner, "127.0.0.0/24", "192.168.0.0/16", "::1", "fe80::/10")
			tester.AssertEqual(t, nil, err)
			assertAccept(t, inner, ln, tc)
		})
	}
}
