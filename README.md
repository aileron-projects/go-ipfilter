<!-- markdownlint-disable MD033 MD041 -->

<div align="center">

[![Release](https://img.shields.io/github/v/release/aileron-projects/go-ipfilter?sort=semver)](https://github.com/aileron-projects/go-ipfilter/releases)
[![Reference](https://pkg.go.dev/badge/github.com/aileron-projects/go-ipfilter.svg)](https://pkg.go.dev/github.com/aileron-projects/go-ipfilter)
[![Test](https://github.com/aileron-projects/go-ipfilter/actions/workflows/test.yaml/badge.svg)](https://github.com/aileron-projects/go-ipfilter/actions/workflows/test.yaml)
[![Wiki](https://img.shields.io/badge/-DeepWiki-grey?logo=github)](https://deepwiki.com/aileron-projects/go-ipfilter)
[![Insights](https://img.shields.io/badge/-OSS%20Insights-grey?logo=github)](https://deps.dev/go/github.com%2Faileron-projects%2Fgo-ipfilter)

</div>

# go-ipfilter

**IP whitelist, blacklist and net.Listener wrappers for Go.**

## Features

- IP whitelist (`Whitelist`) and blacklist (`Blacklist`)
- IPv4 and IPv6, single addresses and CIDR prefixes
- `net.Listener` wrappers that drop connections from disallowed IPs
- Fast lookup with a binary trie, zero allocations per check
- No third-party dependencies (standard library only)

## Installation

```sh
go get github.com/aileron-projects/go-ipfilter
```

Requires Go 1.26 or later (see [go.mod](./go.mod)).

## Quick start

### Whitelist

```go
wl := ipfilter.NewWhitelist()
if err := wl.Allow("127.0.0.1", "192.168.0.0/16", "fd00::/48"); err != nil {
    log.Fatal(err)
}

wl.Allowed("127.0.0.1")   // true
wl.Allowed("192.168.2.2") // true
wl.Allowed("10.0.0.1")    // false
wl.Allowed("fd00::1")     // true
```

### Blacklist

```go
bl := ipfilter.NewBlacklist()
if err := bl.Disallow("127.0.0.1", "192.168.0.0/16"); err != nil {
    log.Fatal(err)
}

bl.Allowed("127.0.0.1")   // false
bl.Allowed("192.168.2.2") // false
bl.Allowed("10.0.0.1")    // true
```

### Listener

`WhitelistListener` and `BlacklistListener` wrap a `net.Listener`.
Connections from disallowed remote IPs are closed immediately.
`Accept` skips them and returns only allowed connections.

```go
ln, err := net.Listen("tcp", ":8080")
if err != nil {
    log.Fatal(err)
}

ln, err = ipfilter.WhitelistListener(ln, "127.0.0.0/8", "::1")
if err != nil {
    log.Fatal(err)
}

log.Fatal(http.Serve(ln, handler))
```

## Behavior

- Each list method has three variants for different input types:

  | Input            | Whitelist     | Blacklist        |
  | :--------------- | :------------ | :--------------- |
  | `string`         | `Allow`       | `Disallow`       |
  | `netip.Addr`     | `AllowAddr`   | `DisallowAddr`   |
  | `netip.Prefix`   | `AllowPrefix` | `DisallowPrefix` |

  Checks use `Allowed(string)` or `AllowedAddr(netip.Addr)`.
- Strings containing `/` are parsed as CIDR prefixes, others as addresses.
  `Allow` and `Disallow` return the first parse error.
- `/0` matches all addresses of that family: `0.0.0.0/0` for IPv4, `::/0` for IPv6.
  IPv4 and IPv6 are matched separately.
- IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are treated as IPv4 addresses,
  both when adding and when checking. For example, `::ffff:10.1.2.3` matches `10.0.0.0/8`,
  and `::ffff:10.0.0.0/104` is added as `10.0.0.0/8`.
  Mapped prefixes shorter than 96 bits are added as IPv6 prefixes and do not match IPv4 addresses.
- Invalid addresses passed to `Allowed` are always rejected, even by `Blacklist`.
- Adding entries is not safe for concurrent use. Add all entries before checking addresses concurrently.

## Docs & Examples

- [GoDoc](https://pkg.go.dev/github.com/aileron-projects/go-ipfilter)
- [example_test.go](./example_test.go)
- [examples/whitelist/](./examples/whitelist/): IP whitelist
- [examples/blacklist/](./examples/blacklist/): IP blacklist
- [examples/whitelist-server/](./examples/whitelist-server/): HTTP server with a whitelist listener
- [examples/blacklist-server/](./examples/blacklist-server/): HTTP server with a blacklist listener

## Benchmarks

Run `go test -bench . -benchmem` to measure on your machine.
See [benchmark_test.go](./benchmark_test.go) for the worst-case scenarios being measured.

## References

- [Wikipedia: Trie](https://en.wikipedia.org/wiki/Trie)

## License

[Apache License 2.0](./LICENSE)
