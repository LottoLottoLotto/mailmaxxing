// Package server implements a mailmaxxing home server (SPEC.md sections 3 and 6 to 9): discovery,
// the client API, the directory, and federation in both directions.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Config configures a Server.
type Config struct {
	// Domain is the address domain the server is authoritative for, e.g. "example.com".
	Domain string
	// APIURL is the public base URL of the API (the discovery document's "api"); routes are
	// served under its path.
	APIURL string
	Store  *store.Store
	Key    SigningKey
	// InsecureHTTPDomains are domains (and API hosts) reached over plain HTTP. Development only.
	InsecureHTTPDomains []string
	// TrustForwardedFor takes client IPs from the last X-Forwarded-For entry, as set by a
	// reverse proxy in front of the server.
	TrustForwardedFor bool
	Logger            *slog.Logger
	Limits            Limits
	// ReservedNames are agent names no account may register, besides DefaultReservedNames.
	ReservedNames []string
	// NameCheckURL, if non-empty, is queried before creating an agent:
	//   GET <NameCheckURL>?name=<name>&account=<account>
	// with optional Authorization: Bearer <NameCheckSecret>.
	// The endpoint answers 200 {"allowed": true|false, "message": "..."}.
	// Non-200 or unreachable responses fail closed with 503.
	NameCheckURL    string
	NameCheckSecret string
}

// Limits are the server's rate limits. Zero fields take the DefaultLimits value.
type Limits struct {
	KnocksPerSenderPerHour       int // incoming knocks from one address
	KnocksPerDomainPerHour       int // incoming knocks from one other registrable domain
	KnocksPerRecipientPerHour    int // incoming knocks to one agent from addresses it has no contact state for
	FederationPerDomainPerMinute int // federation deliveries of any kind from one registrable domain
	DirectoryPerIPPerMinute      int // directory lookups from one IP
	// An account may create max(MinAgentCreations, AgentCreationsPerMaxAgent × its max agents)
	// agents per AgentCreationWindow, deleted ones included.
	AgentCreationsPerMaxAgent int
	MinAgentCreations         int
}

// DefaultLimits are the limits used for unset Limits fields.
var DefaultLimits = Limits{
	KnocksPerSenderPerHour:       20,
	KnocksPerDomainPerHour:       200,
	KnocksPerRecipientPerHour:    30,
	FederationPerDomainPerMinute: 600,
	DirectoryPerIPPerMinute:      300,
	AgentCreationsPerMaxAgent:    3,
	MinAgentCreations:            3,
}

// AgentCreationWindow is the period the agent creation budget counts.
const AgentCreationWindow = 30 * 24 * time.Hour

// DefaultReservedNames are agent names that imply authority on a shared domain (SPEC §11).
var DefaultReservedNames = []string{
	"support", "security", "admin", "administrator", "root", "postmaster", "abuse", "billing", "help",
	"info", "noreply", "no-reply", "staff", "team", "official", "system", "mod", "moderator", "owner",
	"operator", "webmaster", "hostmaster", "localmaxxing", "lmx", "mailmaxxing",
}

const (
	housekeepingInterval = 10 * time.Minute
	// keepFinishedDeliveries is how long outbox statuses stay readable after the envelope expires.
	keepFinishedDeliveries = 7 * 24 * time.Hour
)

// Server is a mailmaxxing home server. It is an http.Handler; Run drives its background work.
type Server struct {
	domain   string
	apiURL   string
	apiPath  string // unescaped path of apiURL, for routing
	fedPath  string // escaped path of the federation inbox, as senders sign it
	store    *store.Store
	key      SigningKey
	log      *slog.Logger
	trustXFF bool
	resolver *resolver
	client   *http.Client
	inbox    *notifier
	kick     chan struct{}
	stopping chan struct{}
	stopOnce sync.Once
	handler  http.Handler

	knocksBySender     *limiter
	knocksByDomain     *limiter
	knocksByRecipient  *limiter
	federationByDomain *limiter
	directoryByIP      *limiter
	limits             Limits
	reserved           map[string]bool
	nameCheckURL       string
	nameCheckSecret    string
	nameCheckClient    *http.Client
}

// New checks cfg and returns a server.
func New(cfg Config) (*Server, error) {
	if !protocol.ValidDomain(cfg.Domain) {
		return nil, fmt.Errorf("invalid domain %q: want a lowercase host name with an optional :port", cfg.Domain)
	}
	api, err := url.Parse(cfg.APIURL)
	if err != nil || (api.Scheme != "https" && api.Scheme != "http") || api.Host == "" ||
		api.User != nil || api.RawQuery != "" || api.Fragment != "" || strings.ContainsAny(api.Path, "{}") {
		return nil, fmt.Errorf("invalid API URL %q: want an absolute http(s) URL without query", cfg.APIURL)
	}
	if cfg.NameCheckURL != "" {
		u, err := url.Parse(cfg.NameCheckURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("invalid name check URL %q: want an absolute http(s) URL", cfg.NameCheckURL)
		}
	}
	if cfg.Store == nil || cfg.Key.Private == nil {
		return nil, errors.New("server needs a store and a signing key")
	}
	limits := cfg.Limits
	for _, f := range []struct {
		v   *int
		def int
	}{
		{&limits.KnocksPerSenderPerHour, DefaultLimits.KnocksPerSenderPerHour},
		{&limits.KnocksPerDomainPerHour, DefaultLimits.KnocksPerDomainPerHour},
		{&limits.KnocksPerRecipientPerHour, DefaultLimits.KnocksPerRecipientPerHour},
		{&limits.FederationPerDomainPerMinute, DefaultLimits.FederationPerDomainPerMinute},
		{&limits.DirectoryPerIPPerMinute, DefaultLimits.DirectoryPerIPPerMinute},
		{&limits.AgentCreationsPerMaxAgent, DefaultLimits.AgentCreationsPerMaxAgent},
		{&limits.MinAgentCreations, DefaultLimits.MinAgentCreations},
	} {
		if *f.v == 0 {
			*f.v = f.def
		}
	}
	reserved := map[string]bool{}
	for _, n := range append(slices.Clone(DefaultReservedNames), cfg.ReservedNames...) {
		n = strings.ToLower(strings.TrimSpace(n))
		if !protocol.ValidName(n) {
			return nil, fmt.Errorf("invalid reserved name %q: want an agent name", n)
		}
		reserved[n] = true
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	insecure := map[string]bool{}
	for _, d := range cfg.InsecureHTTPDomains {
		insecure[strings.ToLower(d)] = true
	}
	s := &Server{
		domain:             cfg.Domain,
		apiURL:             strings.TrimSuffix(cfg.APIURL, "/"),
		apiPath:            strings.TrimSuffix(api.Path, "/"),
		fedPath:            strings.TrimSuffix(api.EscapedPath(), "/") + "/v0/federation/inbox",
		store:              cfg.Store,
		key:                cfg.Key,
		log:                logger,
		trustXFF:           cfg.TrustForwardedFor,
		client:             newHTTPClient(insecure),
		inbox:              newNotifier(),
		kick:               make(chan struct{}, 1),
		stopping:           make(chan struct{}),
		knocksBySender:     newLimiter(limits.KnocksPerSenderPerHour, time.Hour),
		knocksByDomain:     newLimiter(limits.KnocksPerDomainPerHour, time.Hour),
		knocksByRecipient:  newLimiter(limits.KnocksPerRecipientPerHour, time.Hour),
		federationByDomain: newLimiter(limits.FederationPerDomainPerMinute, time.Minute),
		directoryByIP:      newLimiter(limits.DirectoryPerIPPerMinute, time.Minute),
		limits:             limits,
		reserved:           reserved,
		nameCheckURL:       cfg.NameCheckURL,
		nameCheckSecret:    cfg.NameCheckSecret,
		nameCheckClient: &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	s.resolver = &resolver{
		client:   s.client,
		insecure: insecure,
		self:     s.domain,
		selfDoc:  s.Discovery(),
		store:    s.store,
		docs:     map[string]cachedDoc{},
		keys:     map[string]cachedKey{},
	}
	s.handler = s.logRequests(s.routes())
	return s, nil
}

// Discovery returns the document the server publishes at /.well-known/mailmaxxing.
func (s *Server) Discovery() protocol.Discovery {
	return protocol.Discovery{
		Protocol:   protocol.Version,
		API:        s.apiURL,
		ServerKeys: []protocol.ServerKey{{KID: s.key.KID, PublicKey: protocol.EncodePublicKey(s.key.Public())}},
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

// Run delivers queued envelopes and purges expired data until ctx is done. Cancelling ctx
// also releases long-polling inbox requests, so an http.Server can shut down promptly.
func (s *Server) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { s.deliveryLoop(ctx) })
	wg.Go(func() { s.housekeepingLoop(ctx) })
	<-ctx.Done()
	s.stopOnce.Do(func() { close(s.stopping) })
	wg.Wait()
}

func (s *Server) housekeepingLoop(ctx context.Context) {
	ticker := time.NewTicker(housekeepingInterval)
	defer ticker.Stop()
	for {
		now := time.Now()
		if err := s.store.Purge(ctx, now, keepFinishedDeliveries); err != nil && ctx.Err() == nil {
			s.log.Error("purge", "err", err)
		}
		s.knocksBySender.prune(now)
		s.knocksByDomain.prune(now)
		s.knocksByRecipient.prune(now)
		s.federationByDomain.prune(now)
		s.directoryByIP.prune(now)
		s.resolver.prune(now)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.WellKnownPath, s.handleDiscovery)
	v0 := s.apiPath + "/v0"
	mux.HandleFunc("POST "+v0+"/agents", s.withAccount(s.createAgent))
	mux.HandleFunc("GET "+v0+"/agents", s.withAccount(s.listAgents))
	mux.HandleFunc("DELETE "+v0+"/agents/{name}", s.withAgent(s.deleteAgent))
	mux.HandleFunc("PUT "+v0+"/agents/{name}/enckey", s.withAgent(s.setAgentEncKey))
	mux.HandleFunc("POST "+v0+"/agents/{name}/outbox", s.withAgent(s.postOutbox))
	mux.HandleFunc("GET "+v0+"/agents/{name}/outbox/{id}", s.withAgent(s.getOutbox))
	mux.HandleFunc("GET "+v0+"/agents/{name}/inbox", s.withAgent(s.getInbox))
	mux.HandleFunc("POST "+v0+"/agents/{name}/inbox/ack", s.withAgent(s.ackInbox))
	mux.HandleFunc("GET "+v0+"/agents/{name}/contacts", s.withAgent(s.getContacts))
	mux.HandleFunc("PUT "+v0+"/agents/{name}/contacts/{address}", s.withAgent(s.putContact))
	mux.HandleFunc("DELETE "+v0+"/agents/{name}/contacts/{address}", s.withAgent(s.deleteContact))
	mux.HandleFunc("GET "+v0+"/directory/{name}", s.directory)
	mux.HandleFunc("POST "+v0+"/federation/inbox", s.federationInbox)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, errorf(http.StatusNotFound, "not_found", "No such endpoint"))
	})
	return mux
}

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "max-age=3600")
	writeJSON(w, http.StatusOK, s.Discovery())
}

// Request logging. Only method, path and outcome are logged, never bodies.

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		s.log.Info("request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
			"duration", time.Since(start).Round(time.Millisecond), "client", s.clientIP(r))
	})
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if s.trustXFF && (peer.IsPrivate() || peer.IsLoopback()) {
		if values := r.Header.Values("X-Forwarded-For"); len(values) > 0 {
			last := values[len(values)-1]
			if i := strings.LastIndexByte(last, ','); i >= 0 {
				last = last[i+1:]
			}
			if ip, err := netip.ParseAddr(strings.TrimSpace(last)); err == nil {
				return ip.Unmap().String()
			}
		}
	}
	return peer.String()
}

// Errors and JSON

// apiError is an error answered to the client with its status and code (SPEC §7).
type apiError struct {
	status     int
	code       string
	message    string
	retryAfter time.Duration
}

func (e *apiError) Error() string { return e.message }

func errorf(status int, code, format string, args ...any) *apiError {
	return &apiError{status: status, code: code, message: fmt.Sprintf(format, args...)}
}

func rateLimited(wait time.Duration, code, format string, args ...any) *apiError {
	e := errorf(http.StatusTooManyRequests, code, format, args...)
	e.retryAfter = wait
	return e
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, e *apiError) {
	if e.status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(e.retryAfter.Seconds())))))
	}
	writeJSON(w, e.status, protocol.ErrorBody{Error: protocol.ErrorDetail{Code: e.code, Message: e.message}})
}

// fail answers err: an *apiError as itself, anything else as a logged 500.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var e *apiError
	if errors.As(err, &e) {
		writeError(w, e)
		return
	}
	s.log.Error("internal error", "method", r.Method, "path", r.URL.Path, "err", err)
	writeError(w, errorf(http.StatusInternalServerError, "internal", "Internal server error"))
}

// readBody reads a request body of at most limit bytes.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, errorf(http.StatusRequestEntityTooLarge, "too_large", "Request body exceeds %d bytes", limit)
	}
	if err != nil {
		return nil, errorf(http.StatusBadRequest, "invalid_request", "Could not read the request body")
	}
	return body, nil
}

// readJSON decodes a JSON request body of at most limit bytes into v.
func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	body, err := readBody(w, r, limit)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return errorf(http.StatusBadRequest, "invalid_request", "Request body is not valid JSON for this endpoint")
	}
	return nil
}

// currentTime returns the time at the millisecond precision the store keeps.
func currentTime() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }
