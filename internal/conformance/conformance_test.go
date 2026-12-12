package conformance_test

import (
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/conformance"
	"github.com/LottoLottoLotto/mailmaxxing/internal/server"
	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
)

// The whole suite must pass against the reference server, in two shapes: API at the root of
// the domain with two accounts of one agent each (a LocalMaxxing free plan), and API on
// another host under a path with one account.
func TestReferenceServer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		apiPath  string
		apiHost  bool // serve the API on its own listener
		accounts int
	}{
		{name: "root-two-accounts", accounts: 2},
		{name: "path-other-host-one-account", apiPath: "/mailmaxxing", apiHost: true, accounts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			domainLn := listen(t)
			domain := domainLn.Addr().String()
			apiLn, apiHost := domainLn, domain
			if tc.apiHost {
				apiLn = listen(t)
				apiHost = apiLn.Addr().String()
			}
			peerLn := listen(t)
			peerDomain := peerLn.Addr().String()

			st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "mailmaxxing.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			_, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			srv, err := server.New(server.Config{
				Domain:              domain,
				APIURL:              "http://" + apiHost + tc.apiPath,
				Store:               st,
				Key:                 server.NewSigningKey(priv),
				InsecureHTTPDomains: []string{peerDomain},
				Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
				// The suite creates many agents; docs/conformance.md asks operators for the same.
				Limits: server.Limits{MinAgentCreations: 1000},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			ran := make(chan struct{})
			go func() {
				srv.Run(ctx)
				close(ran)
			}()
			var created atomic.Int64
			h := countCreations(srv, &created)
			serve(t, domainLn, h)
			if tc.apiHost {
				serve(t, apiLn, h)
			}
			t.Cleanup(func() {
				cancel()
				<-ran
			})

			maxAgents := 2
			if tc.accounts == 2 {
				maxAgents = 1
			}
			var tokens []string
			for i := range tc.accounts {
				name := []string{"first", "second"}[i]
				if err := st.AddAccount(context.Background(), store.Account{Name: name, MaxAgents: maxAgents, SendsPerDay: 1000, SendsPerMonth: 1000, CreatedAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
				token, err := st.NewToken(context.Background(), name, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				tokens = append(tokens, token)
			}

			report, err := conformance.Run(context.Background(), conformance.Config{
				Domain:       domain,
				Tokens:       tokens,
				InsecureHTTP: []string{domain, apiHost},
				Peer:         peerLn,
				PeerDomain:   peerDomain,
				RetryTimeout: 2 * time.Minute,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range report.Results {
				switch {
				case r.Status == conformance.Fail, r.Status == conformance.Warn, r.Status == conformance.Error:
					t.Errorf("%s %s (%s): %s", r.Status, r.ID, r.Title, r.Detail)
				case r.Status == conformance.Skip && !(tc.accounts == 1 && r.ID == "7-foreign-agent-404"):
					t.Errorf("%s skipped: %s", r.ID, r.Detail)
				}
			}
			if got, want := len(report.Results), len(conformance.Checks()); got != want {
				t.Errorf("%d results for %d checks", got, want)
			}
			t.Logf("%d agents created", created.Load())
			if n := created.Load(); n > conformance.AgentsPerRun {
				t.Errorf("the run created %d agents; docs and conformance.AgentsPerRun say at most %d", n, conformance.AgentsPerRun)
			}
		})
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// countCreations counts the agents the suite creates, to keep conformance.AgentsPerRun true.
func countCreations(h http.Handler, n *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		h.ServeHTTP(rec, r)
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v0/agents") && rec.status == http.StatusCreated {
			n.Add(1)
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Flush lets long-polling answers through.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func serve(t *testing.T, ln net.Listener, h http.Handler) {
	hs := &http.Server{Handler: h}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
}
