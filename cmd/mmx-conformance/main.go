// Command mmx-conformance tests a mailmaxxing server against SPEC.md over HTTP.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/conformance"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

var usage = `mmx-conformance tests a mailmaxxing server against SPEC.md (` + protocol.Version + `), over HTTP
only, as another implementer would.

Usage:
  mmx-conformance --domain DOMAIN --token TOKEN [--token2 TOKEN]
                  [--peer-listen ADDR [--peer-domain DOMAIN]]
                  [--insecure-http-domains D1,D2] [--only PREFIX,...] [--json]
                  [--delivery-timeout 20s] [--retry-timeout 2m]
  mmx-conformance --list

--token is a client API token of an account on the server; --token2 one of a second account.
With one token, its account must be allowed two agents at once; with two, one each. A full run
creates up to ` + strconv.Itoa(conformance.AgentsPerRun) + ` agents named conformance-<random hex>, one or two at a
time, has about 50 envelopes accepted, and deletes the agents afterwards (their names stay
reserved, as SPEC §7.1 says). Servers that budget agent creations must allow the test accounts that many.

--peer-listen hosts a fake peer domain on ADDR (e.g. 127.0.0.1:8799) for the federation checks;
its domain is ADDR unless --peer-domain names how the server under test reaches it. The server
under test must be allowed to reach that domain over plain HTTP (mmxd: --insecure-http-domain
DOMAIN), which is also what lets it accept an IP-literal domain. Without --peer-listen the
federation checks are skipped.

--insecure-http-domains lists domains and API hosts the suite reaches over plain HTTP, for
testing a server on your machine. --only runs the checks whose ID starts with one of the given
prefixes (e.g. --only 6,9.2). --json prints a JSON report instead of the table.

Each check reports PASS, FAIL (a MUST of SPEC is broken), WARN (a SHOULD is not followed),
SKIP (needs --token2 or --peer-listen) or ERROR (stopped by the test account's limits, such as
its agent-creation budget: a setup problem, not a SPEC failure).

Exit status: 0 when every check that ran passed or warned, 1 when one failed or errored, 2 for
a usage error.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mmx-conformance", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	domain := fs.String("domain", "", "address domain of the server under test")
	token := fs.String("token", "", "client API token of an account on the server")
	token2 := fs.String("token2", "", "client API token of a second account")
	peerListen := fs.String("peer-listen", "", "address to host the fake peer domain on")
	peerDomain := fs.String("peer-domain", "", "domain of the fake peer (default: --peer-listen)")
	insecure := fs.String("insecure-http-domains", "", "comma-separated domains and API hosts reached over plain HTTP")
	only := fs.String("only", "", "comma-separated check ID prefixes to run")
	asJSON := fs.Bool("json", false, "print a JSON report")
	list := fs.Bool("list", false, "list the checks and exit")
	deliveryTimeout := fs.Duration("delivery-timeout", 20*time.Second, "how long to wait for an envelope to arrive")
	retryTimeout := fs.Duration("retry-timeout", 2*time.Minute, "how long to wait for the server to retry a federation delivery")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return 0
		}
		fmt.Fprintf(stderr, "mmx-conformance: %v\n\n%s", err, usage)
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mmx-conformance: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *list {
		w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		for _, c := range conformance.Checks() {
			fmt.Fprintf(w, "%s\t%s\n", c.ID, c.Title)
		}
		w.Flush()
		return 0
	}
	if *domain == "" || *token == "" {
		fmt.Fprint(stderr, "mmx-conformance: --domain and --token are required\n\n"+usage)
		return 2
	}

	cfg := conformance.Config{
		Domain:          strings.ToLower(*domain),
		Tokens:          []string{*token},
		InsecureHTTP:    splitList(*insecure),
		PeerDomain:      strings.ToLower(*peerDomain),
		Only:            splitList(*only),
		DeliveryTimeout: *deliveryTimeout,
		RetryTimeout:    *retryTimeout,
	}
	if *token2 != "" {
		cfg.Tokens = append(cfg.Tokens, *token2)
	}
	if *peerListen != "" {
		host, _, err := net.SplitHostPort(*peerListen)
		if err != nil {
			fmt.Fprintf(stderr, "mmx-conformance: --peer-listen: %v\n", err)
			return 2
		}
		if cfg.PeerDomain == "" {
			if host == "" || net.ParseIP(host).IsUnspecified() {
				fmt.Fprintln(stderr, "mmx-conformance: --peer-domain is required when --peer-listen has no specific host")
				return 2
			}
			cfg.PeerDomain = strings.ToLower(*peerListen)
		}
		ln, err := net.Listen("tcp", *peerListen)
		if err != nil {
			fmt.Fprintf(stderr, "mmx-conformance: %v\n", err)
			return 2
		}
		cfg.Peer = ln
	}
	if !*asJSON {
		width := 0
		for _, c := range conformance.Checks() {
			width = max(width, len(c.ID))
		}
		cfg.Progress = func(r conformance.Result) {
			fmt.Fprintf(stdout, "%-5s  %-*s  %s\n", strings.ToUpper(string(r.Status)), width, r.ID, r.Title)
			if r.Status != conformance.Pass {
				for _, line := range strings.Split(r.Detail, "\n") {
					fmt.Fprintf(stdout, "       %*s  %s\n", width, "", line)
				}
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report, err := conformance.Run(ctx, cfg)
	if err != nil && report.Results == nil {
		fmt.Fprintf(stderr, "mmx-conformance: %v\n", err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(report)
	} else {
		fmt.Fprintf(stdout, "\n%s: %d passed, %d failed, %d warned, %d skipped, %d errored\n",
			report.Domain, report.Passed, report.Failed, report.Warned, report.Skipped, report.Errored)
	}
	if err != nil {
		fmt.Fprintf(stderr, "mmx-conformance: %v\n", err)
		return 1
	}
	if !report.OK() {
		return 1
	}
	return 0
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
