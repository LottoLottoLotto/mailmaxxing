package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// InsecureEnv names the environment variable listing domains discovered over plain HTTP.
const InsecureEnv = "MMX_INSECURE_HTTP_DOMAINS"

// Insecure is the set of domains whose discovery uses plain HTTP (local development only,
// SPEC §3).
type Insecure map[string]bool

// ParseInsecure reads a comma-separated domain list.
func ParseInsecure(list string) Insecure {
	set := Insecure{}
	for _, d := range strings.Split(list, ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			set[d] = true
		}
	}
	return set
}

// DiscoveryURL is where domain publishes its discovery document.
func (in Insecure) DiscoveryURL(domain string) string {
	scheme := "https"
	if in[domain] {
		scheme = "http"
	}
	return scheme + "://" + domain + protocol.WellKnownPath
}

// Discover fetches and checks domain's discovery document (SPEC §3). It follows no
// redirects: the document must come from the domain itself.
func Discover(ctx context.Context, hc *http.Client, domain string, in Insecure) (protocol.Discovery, error) {
	if !protocol.ValidDomain(domain) {
		return protocol.Discovery{}, fmt.Errorf("invalid domain %q", domain)
	}
	if hc == nil {
		hc = DefaultHTTPClient(in)
	}
	noRedirects := *hc
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("discovery does not follow redirects")
	}
	var d protocol.Discovery
	if err := doJSON(ctx, &noRedirects, http.MethodGet, in.DiscoveryURL(domain), "", nil, &d); err != nil {
		return protocol.Discovery{}, fmt.Errorf("discovery for %s: %w", domain, err)
	}
	if d.Protocol != protocol.Version {
		return protocol.Discovery{}, fmt.Errorf("discovery for %s: server speaks %q, this client %s", domain, d.Protocol, protocol.Version)
	}
	u, err := url.Parse(d.API)
	if err != nil || !u.IsAbs() || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return protocol.Discovery{}, fmt.Errorf("discovery for %s: api %q is not an absolute http(s) URL", domain, d.API)
	}
	if u.Scheme == "http" && !in[domain] {
		return protocol.Discovery{}, fmt.Errorf("discovery for %s: api %q must use https", domain, d.API)
	}
	d.API = strings.TrimRight(d.API, "/")
	return d, nil
}

// Directory looks up an agent of the server at api (SPEC §8). It needs no token.
func Directory(ctx context.Context, hc *http.Client, api, name string) (protocol.DirectoryEntry, error) {
	var out protocol.DirectoryEntry
	err := doJSON(ctx, hc, http.MethodGet, strings.TrimRight(api, "/")+"/v0/directory/"+url.PathEscape(name), "", nil, &out)
	return out, err
}

// Lookup resolves address through its domain's discovery and directory.
func Lookup(ctx context.Context, hc *http.Client, address protocol.Address, in Insecure) (protocol.DirectoryEntry, error) {
	d, err := Discover(ctx, hc, address.Domain, in)
	if err != nil {
		return protocol.DirectoryEntry{}, err
	}
	entry, err := Directory(ctx, hc, d.API, address.Name)
	if err != nil {
		return protocol.DirectoryEntry{}, err
	}
	if entry.Address != address.String() {
		return protocol.DirectoryEntry{}, fmt.Errorf("directory of %s answered for %q", address.Domain, entry.Address)
	}
	if _, err := protocol.DecodePublicKey(entry.PublicKey); err != nil {
		return protocol.DirectoryEntry{}, fmt.Errorf("directory of %s: %w", address.Domain, err)
	}
	return entry, nil
}
