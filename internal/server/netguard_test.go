package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

func TestPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "2606:4700::1111": true, "64:ff9b::808:808": true, "2002:808:808::1": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "255.255.255.255": false, "198.18.0.1": false,
		"::1": false, "::": false, "fc00::1": false, "fd12::1": false, "fe80::1": false, "ff02::1": false,
		"::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false, "2002:a00:1::1": false,
		"2001:db8::1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestRegistrableDomain(t *testing.T) {
	for domain, want := range map[string]string{
		"example.com":          "example.com",
		"mx.a.example.com:443": "example.com",
		"mail.evil.co.uk:8443": "evil.co.uk",
		"co.uk":                "co.uk",
		"localhost:8701":       "localhost",
		"127.0.0.1:8701":       "127.0.0.1",
		"203.0.113.9":          "203.0.113.9",
	} {
		if got := registrableDomain(domain); got != want {
			t.Errorf("registrableDomain(%s) = %q, want %q", domain, got, want)
		}
	}
	for domain, want := range map[string]bool{"127.0.0.1": true, "127.0.0.1:80": true, "10.0.0.1": true, "example.com": false, "localhost:80": false} {
		if got := ipLiteral(domain); got != want {
			t.Errorf("ipLiteral(%s) = %v", domain, got)
		}
	}
}

func TestHTTPClientGuards(t *testing.T) {
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	host := strings.TrimPrefix(target.URL, "http://")

	// Loopback is refused at connect time unless the host is a development host.
	_, err := newHTTPClient(nil).Get(target.URL)
	if !errors.Is(err, errNonPublicAddress) || hits != 0 {
		t.Fatalf("loopback without exemption: %v, %d hits", err, hits)
	}
	resp, err := newHTTPClient(map[string]bool{host: true}).Get(target.URL)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("development host: %v %v", resp, err)
	}
	resp.Body.Close()

	// Redirects are not followed.
	resp, err = newHTTPClient(map[string]bool{host: true}).Get(target.URL + "/redirect")
	if err != nil || resp.StatusCode != http.StatusFound || hits != 2 {
		t.Fatalf("redirect: %v %v, %d hits", resp, err, hits)
	}
	resp.Body.Close()
}

func TestRememberUntilClamps(t *testing.T) {
	now := time.Now()
	limit := now.Add(protocol.MaxLifetime + protocol.MaxFederationSkew)
	if got := rememberUntil(protocol.Envelope{ExpiresAt: now.Add(time.Hour)}, now); !got.Equal(now.Add(time.Hour)) {
		t.Fatalf("near expiry changed: %s", got)
	}
	if got := rememberUntil(protocol.Envelope{ExpiresAt: now.Add(30 * 24 * time.Hour)}, now); !got.Equal(limit) {
		t.Fatalf("far expiry not clamped: %s", got)
	}
}
