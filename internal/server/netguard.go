package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Outgoing requests go to hosts that strangers name (SPEC §3), so they must not reach the
// server's own network: loopback, private ranges, the cloud metadata service and the like.

// nonPublic are the ranges outgoing requests may not connect to. Addresses embedded in NAT64
// and 6to4 addresses are checked as IPv4 (see publicAddr).
var nonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",       // "this network"
		"10.0.0.0/8",      // private
		"100.64.0.0/10",   // carrier-grade NAT
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local, cloud metadata
		"172.16.0.0/12",   // private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // documentation
		"192.88.99.0/24",  // 6to4 relay anycast
		"192.168.0.0/16",  // private
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation
		"203.0.113.0/24",  // documentation
		"224.0.0.0/4",     // multicast
		"240.0.0.0/4",     // reserved, broadcast
		"::/128",          // unspecified
		"::1/128",         // loopback
		"64:ff9b:1::/48",  // local-use NAT64
		"100::/64",        // discard
		"2001::/23",       // IETF protocol assignments, incl. Teredo
		"2001:db8::/32",   // documentation
		"fc00::/7",        // unique local
		"fe80::/10",       // link-local
		"fec0::/10",       // site-local (deprecated)
		"ff00::/8",        // multicast
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

var (
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
	sixTo4 = netip.MustParsePrefix("2002::/16")
)

// publicAddr reports whether ip is a public unicast address.
func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	if ip.Is6() {
		b := ip.As16()
		switch {
		case nat64.Contains(ip):
			return publicAddr(netip.AddrFrom4([4]byte(b[12:16])))
		case sixTo4.Contains(ip):
			return publicAddr(netip.AddrFrom4([4]byte(b[2:6])))
		}
	}
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var errNonPublicAddress = errors.New("refusing to connect to a non-public address")

// guardControl refuses, at connect time, any address publicAddr rejects. Checking the address
// actually dialed (not the name) defeats DNS rebinding.
func guardControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !publicAddr(ap.Addr()) {
		return fmt.Errorf("%w %s", errNonPublicAddress, address)
	}
	return nil
}

// hostOf strips the port from a domain or host:port.
func hostOf(domain string) string {
	if host, _, err := net.SplitHostPort(domain); err == nil {
		return host
	}
	return domain
}

// ipLiteral reports whether a domain's host is an IP address.
func ipLiteral(domain string) bool {
	_, err := netip.ParseAddr(strings.Trim(hostOf(domain), "[]"))
	return err == nil
}

// registrableDomain is the unit rate limits count a sending domain in: the registrable domain
// (eTLD+1) of its host, so subdomains and ports of one domain share a budget. IP literals and
// names without a registrable part count as their host.
func registrableDomain(domain string) string {
	host := hostOf(domain)
	if ipLiteral(host) {
		return host
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// insecureHost reports whether a dial target or domain is configured for plain-HTTP development,
// by its host:port or its host alone.
func insecureHost(insecure map[string]bool, hostport string) bool {
	return insecure[hostport] || insecure[hostOf(hostport)]
}

// newHTTPClient returns the client for outgoing requests. It connects only to public addresses,
// except for plain-HTTP development hosts; uses no proxy from the environment, since a proxy
// would make the address checks moot; and follows no redirects: a federation POST is signed for
// one URL, and a redirect could lead a lookup to a host the checks did not see.
func newHTTPClient(insecure map[string]bool) *http.Client {
	guarded := &net.Dialer{Timeout: 10 * time.Second, Control: guardControl}
	open := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if insecureHost(insecure, addr) {
				return open.DialContext(ctx, network, addr)
			}
			return guarded.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
