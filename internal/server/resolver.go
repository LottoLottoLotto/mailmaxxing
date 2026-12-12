package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

const (
	discoveryTTL = time.Hour        // SPEC §3
	agentKeyTTL  = 10 * time.Minute // SPEC §9 step 4
	// recheckAfter is how old a cached entry must be before a failed check against it
	// (an unknown kid, a signature that does not verify) is retried with a fresh fetch.
	recheckAfter = time.Minute
	maxDocBytes  = 64 << 10
)

// unavailableError marks a lookup that failed for reasons worth retrying: a network error or
// a 429/5xx answer.
type unavailableError struct{ err error }

func (e unavailableError) Error() string { return e.err.Error() }
func (e unavailableError) Unwrap() error { return e.err }

func isUnavailable(err error) bool {
	var u unavailableError
	return errors.As(err, &u)
}

// resolver finds other servers' discovery documents and agent keys, with in-memory caches.
type resolver struct {
	client   *http.Client
	insecure map[string]bool
	self     string
	selfDoc  protocol.Discovery
	store    *store.Store

	mu   sync.Mutex
	docs map[string]cachedDoc
	keys map[string]cachedKey
}

type cachedDoc struct {
	doc     protocol.Discovery
	fetched time.Time
}

type cachedKey struct {
	key     ed25519.PublicKey
	fetched time.Time
}

// discoveryURL applies SPEC §3: HTTPS, except for domains configured for plain HTTP.
func (r *resolver) discoveryURL(domain string) string {
	scheme := "https"
	if r.insecure[domain] {
		scheme = "http"
	}
	return scheme + "://" + domain + protocol.WellKnownPath
}

// errIPLiteral refuses peer domains that are IP addresses (SPEC §3).
var errIPLiteral = errors.New("IP-literal domains are not accepted")

var errUnsupportedProtocol = errors.New("unsupported protocol")

// checkPeerDomain refuses domains this server must not look up for a peer: IP literals, unless
// configured for plain-HTTP development.
func (r *resolver) checkPeerDomain(domain string) error {
	if ipLiteral(domain) && !insecureHost(r.insecure, domain) {
		return errIPLiteral
	}
	return nil
}

// discovery returns domain's discovery document, fetching it when no cached copy is younger
// than maxAge.
func (r *resolver) discovery(ctx context.Context, domain string, maxAge time.Duration, now time.Time) (protocol.Discovery, error) {
	if domain == r.self {
		return r.selfDoc, nil
	}
	if err := r.checkPeerDomain(domain); err != nil {
		return protocol.Discovery{}, err
	}
	r.mu.Lock()
	c, ok := r.docs[domain]
	r.mu.Unlock()
	if ok && now.Sub(c.fetched) < maxAge {
		return c.doc, nil
	}
	var doc protocol.Discovery
	if err := r.getJSON(ctx, r.discoveryURL(domain), &doc); err != nil {
		return protocol.Discovery{}, fmt.Errorf("discovery for %s: %w", domain, err)
	}
	if err := r.checkDiscovery(domain, &doc); err != nil {
		return protocol.Discovery{}, fmt.Errorf("discovery for %s: %w", domain, err)
	}
	r.mu.Lock()
	r.docs[domain] = cachedDoc{doc: doc, fetched: now}
	r.mu.Unlock()
	return doc, nil
}

func (r *resolver) checkDiscovery(domain string, doc *protocol.Discovery) error {
	// Versions of 0.x do not interoperate (SPEC §12), so only this one is accepted.
	if doc.Protocol != protocol.Version {
		return fmt.Errorf("%w %q, want %q", errUnsupportedProtocol, doc.Protocol, protocol.Version)
	}
	if strings.ContainsAny(doc.API, "?#") {
		return errors.New("api must not have a query or fragment")
	}
	doc.API = strings.TrimSuffix(doc.API, "/")
	api, err := url.Parse(doc.API)
	if err != nil || !api.IsAbs() || api.Host == "" || api.User != nil || api.Opaque != "" {
		return errors.New("api is not an absolute URL without user info")
	}
	if api.Scheme != "https" && !(api.Scheme == "http" && (r.insecure[domain] || insecureHost(r.insecure, api.Host))) {
		return errors.New("api must use https")
	}
	if len(doc.ServerKeys) == 0 {
		return errors.New("no serverKeys")
	}
	return nil
}

// agentKey returns the public key of addr from its server's directory, fetching it when no
// cached copy is younger than maxAge.
func (r *resolver) agentKey(ctx context.Context, addr protocol.Address, maxAge time.Duration, now time.Time) (ed25519.PublicKey, error) {
	if addr.Domain == r.self {
		a, err := r.store.Agent(ctx, addr.Name)
		if err != nil {
			return nil, fmt.Errorf("agent %s: %w", addr, err)
		}
		return protocol.DecodePublicKey(a.PublicKey)
	}
	r.mu.Lock()
	c, ok := r.keys[addr.String()]
	r.mu.Unlock()
	if ok && now.Sub(c.fetched) < maxAge {
		return c.key, nil
	}
	doc, err := r.discovery(ctx, addr.Domain, discoveryTTL, now)
	if err != nil {
		return nil, err
	}
	var entry protocol.DirectoryEntry
	if err := r.getJSON(ctx, doc.API+"/v0/directory/"+url.PathEscape(addr.Name), &entry); err != nil {
		return nil, fmt.Errorf("directory entry for %s: %w", addr, err)
	}
	if entry.Address != addr.String() {
		return nil, fmt.Errorf("directory answered for %q, not %s", entry.Address, addr)
	}
	key, err := protocol.DecodePublicKey(entry.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("directory entry for %s: %w", addr, err)
	}
	r.mu.Lock()
	r.keys[addr.String()] = cachedKey{key: key, fetched: now}
	r.mu.Unlock()
	return key, nil
}

func (r *resolver) getJSON(ctx context.Context, target string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if errors.Is(err, errNonPublicAddress) {
		return err
	}
	if err != nil {
		return unavailableError{err}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return unavailableError{fmt.Errorf("GET %s: HTTP %d", target, resp.StatusCode)}
	default:
		return fmt.Errorf("GET %s: HTTP %d", target, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocBytes+1))
	if err != nil {
		return unavailableError{err}
	}
	if len(body) > maxDocBytes {
		return fmt.Errorf("GET %s: response too large", target)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("GET %s: %w", target, err)
	}
	return nil
}

// prune drops expired cache entries.
func (r *resolver) prune(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, c := range r.docs {
		if now.Sub(c.fetched) >= discoveryTTL {
			delete(r.docs, k)
		}
	}
	for k, c := range r.keys {
		if now.Sub(c.fetched) >= agentKeyTTL {
			delete(r.keys, k)
		}
	}
}
