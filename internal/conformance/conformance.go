// Package conformance tests a mailmaxxing server against SPEC.md over HTTP only, the way the
// implementer of another server would: it needs the server's domain and account tokens, and it
// can host a small fake peer domain to test federation in both directions.
package conformance

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Config says which server to test and how.
type Config struct {
	// Domain is the address domain of the server under test.
	Domain string
	// Tokens are client API tokens of one or two accounts on the server. With one token its
	// account needs room for two agents at once; with two, one agent each is enough.
	Tokens []string
	// InsecureHTTP lists domains and API hosts reached over plain HTTP (local testing only).
	InsecureHTTP []string
	// Peer, when set, is where the fake peer domain listens. The server under test must reach
	// it as PeerDomain over plain HTTP. Without it the federation checks are skipped.
	Peer net.Listener
	// PeerDomain is the peer's address domain; it defaults to Peer's address.
	PeerDomain string
	// Only restricts the run to checks whose ID starts with one of these prefixes.
	Only []string
	// Client makes every request; it defaults to a client with a 60 second timeout.
	Client *http.Client
	// DeliveryTimeout bounds waiting for an envelope to arrive or an outbox status to settle.
	DeliveryTimeout time.Duration
	// RetryTimeout bounds waiting for the server to retry a federation delivery.
	RetryTimeout time.Duration
	// Progress, when set, is called with each result as soon as it is known.
	Progress func(Result)
}

// AgentsPerRun bounds how many agents a full run creates (and deletes again). Servers that
// budget agent creations per account must allow the test accounts this many.
const AgentsPerRun = 100

// Status is the outcome of one check.
type Status string

const (
	Pass Status = "pass"
	// Fail is a server breaking a MUST of SPEC.
	Fail Status = "fail"
	// Warn is a server not following a SHOULD of SPEC.
	Warn Status = "warn"
	// Skip is a check this configuration cannot run (no peer, no second account).
	Skip Status = "skip"
	// Error is a check that could not finish for a reason outside SPEC, such as the test
	// account running out of agents or agent creations.
	Error Status = "error"
)

// Result is the outcome of one check.
type Result struct {
	ID         string `json:"id"`
	Section    string `json:"section"`
	Title      string `json:"title"`
	Status     Status `json:"status"`
	Detail     string `json:"detail,omitempty"`
	DurationMS int64  `json:"durationMs"`
}

// Report is the outcome of a run.
type Report struct {
	Protocol   string    `json:"protocol"`
	Domain     string    `json:"domain"`
	API        string    `json:"api,omitempty"`
	PeerDomain string    `json:"peerDomain,omitempty"`
	StartedAt  time.Time `json:"startedAt"`
	Results    []Result  `json:"results"`
	Passed     int       `json:"passed"`
	Failed     int       `json:"failed"`
	Warned     int       `json:"warned"`
	Skipped    int       `json:"skipped"`
	Errored    int       `json:"errored"`
}

// OK reports whether every check that ran passed or warned.
func (r Report) OK() bool { return r.Failed == 0 && r.Errored == 0 }

// Check describes one check.
type Check struct {
	ID      string `json:"id"`
	Section string `json:"section"`
	Title   string `json:"title"`
	// Should marks a check of a SHOULD: a server that does not pass it gets a warning.
	Should bool `json:"should,omitempty"`
}

// Checks lists every check in run order.
func Checks() []Check {
	out := make([]Check, 0, len(allChecks))
	for _, c := range allChecks {
		out = append(out, Check{ID: c.id, Section: c.section(), Title: c.title, Should: c.should})
	}
	return out
}

type need int

const (
	needPeer   need = 1 << iota // the fake peer domain
	needToken2                  // a second account
)

type check struct {
	id     string
	title  string
	needs  need
	should bool
	run    func(c *C) error
}

func (c check) section() string { s, _, _ := strings.Cut(c.id, "-"); return s }

// allChecks is every check in run order; the checks_*.go files define the groups.
var allChecks = concat(discoveryChecks, clientChecks, agentChecks, directoryChecks, envelopeChecks,
	outboxChecks, consentChecks, contactChecks, inboxChecks, e2eChecks, federationChecks)

func concat(groups ...[]check) []check {
	var out []check
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// skipError marks a check that could not run in this configuration.
type skipError struct{ reason string }

func (e skipError) Error() string { return e.reason }

// setupError marks a check stopped by the test account's limits rather than by a SPEC rule.
type setupError struct{ err error }

func (e setupError) Error() string { return "setup problem, not a SPEC failure: " + e.err.Error() }
func (e setupError) Unwrap() error { return e.err }

// Run runs the selected checks against the server and reports each outcome. It returns an
// error for a configuration it cannot run with, or when ctx ends; failing checks are in the
// report. It closes cfg.Peer.
func Run(ctx context.Context, cfg Config) (Report, error) {
	if cfg.Peer != nil {
		defer cfg.Peer.Close()
	}
	if !protocol.ValidDomain(cfg.Domain) {
		return Report{}, fmt.Errorf("invalid domain %q", cfg.Domain)
	}
	if len(cfg.Tokens) == 0 || cfg.Tokens[0] == "" {
		return Report{}, errors.New("at least one account token is needed")
	}
	if len(cfg.Tokens) > 2 {
		return Report{}, errors.New("at most two account tokens are used")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 60 * time.Second}
	}
	if cfg.DeliveryTimeout <= 0 {
		cfg.DeliveryTimeout = 20 * time.Second
	}
	if cfg.RetryTimeout <= 0 {
		cfg.RetryTimeout = 2 * time.Minute
	}
	selected := selectChecks(cfg.Only)
	if len(selected) == 0 {
		return Report{}, fmt.Errorf("no check ID starts with %s", strings.Join(cfg.Only, " or "))
	}

	s := newSuite(cfg)
	report := Report{Protocol: protocol.Version, Domain: cfg.Domain, StartedAt: time.Now().UTC()}
	setupErr := s.discover(ctx)
	report.API = s.api
	if cfg.Peer != nil {
		domain := cfg.PeerDomain
		if domain == "" {
			domain = cfg.Peer.Addr().String()
		}
		if !protocol.ValidDomain(domain) {
			return Report{}, fmt.Errorf("invalid peer domain %q: set one the server under test can reach", domain)
		}
		if domain == cfg.Domain {
			return Report{}, errors.New("the peer domain must differ from the server's domain")
		}
		p, err := startPeer(s, cfg.Peer, domain)
		if err != nil {
			return Report{}, err
		}
		defer p.close()
		s.peer = p
		report.PeerDomain = domain
	}

	for _, chk := range selected {
		start := time.Now()
		res := Result{ID: chk.id, Section: chk.section(), Title: chk.title}
		err := s.runCheck(ctx, chk, setupErr)
		res.DurationMS = time.Since(start).Milliseconds()
		var skip skipError
		var setup setupError
		switch {
		case err == nil:
			res.Status = Pass
			report.Passed++
		case errors.As(err, &skip):
			res.Status, res.Detail = Skip, skip.reason
			report.Skipped++
		case errors.As(err, &setup):
			res.Status, res.Detail = Error, err.Error()
			report.Errored++
		case chk.should:
			res.Status, res.Detail = Warn, err.Error()
			report.Warned++
		default:
			res.Status, res.Detail = Fail, err.Error()
			report.Failed++
		}
		report.Results = append(report.Results, res)
		if cfg.Progress != nil {
			cfg.Progress(res)
		}
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
	}
	return report, nil
}

func selectChecks(only []string) []check {
	if len(only) == 0 {
		return allChecks
	}
	var out []check
	for _, c := range allChecks {
		for _, prefix := range only {
			if strings.HasPrefix(c.id, prefix) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

func (s *suite) runCheck(ctx context.Context, chk check, setupErr error) (err error) {
	switch {
	case setupErr != nil && chk.section() != "3":
		return skipError{"discovery failed: " + setupErr.Error()}
	case chk.needs&needPeer != 0 && s.peer == nil:
		return skipError{"needs the fake peer domain (--peer-listen)"}
	case chk.needs&needToken2 != 0 && len(s.cfg.Tokens) < 2:
		return skipError{"needs a second account (--token2)"}
	}
	c := &C{ctx: ctx, s: s}
	defer c.cleanup()
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("check panicked: %v\n%s", p, debug.Stack())
		}
	}()
	return chk.run(c)
}

// C is the state of one running check: its context and what to clean up afterwards.
type C struct {
	ctx      context.Context
	s        *suite
	cleanups []func(context.Context)
}

// onCleanup registers f to run when the check ends, pass or fail.
func (c *C) onCleanup(f func(context.Context)) { c.cleanups = append(c.cleanups, f) }

func (c *C) cleanup() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), 30*time.Second)
	defer cancel()
	for i := len(c.cleanups) - 1; i >= 0; i-- {
		c.cleanups[i](ctx)
	}
}
