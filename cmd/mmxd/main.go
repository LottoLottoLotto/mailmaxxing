// Command mmxd is the mailmaxxing reference server.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/server"
	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

const usage = `mmxd is the mailmaxxing reference server.

Usage:
  mmxd serve --data DIR --domain DOMAIN [--api-url URL] [--listen ADDR]
                   [--insecure-http-domain DOMAIN ...] [--trust-forwarded-for]
                   [--admin-listen ADDR --admin-secret-file PATH]
                   [--reserved-names-file PATH] [--name-check-url URL]
                   [--min-agent-creations N] [--agent-creations-per-max-agent N]
  mmxd user add NAME [--max-agents N] [--sends-per-day N] [--sends-per-month N] --data DIR
  mmxd user set NAME [--max-agents N] [--sends-per-day N] [--sends-per-month N]
                   [--locked=true|false] --data DIR
  mmxd user token NAME --data DIR
  mmxd user revoke-tokens NAME --data DIR
  mmxd user suspend NAME [--reason R] --data DIR
  mmxd user unsuspend NAME --data DIR
  mmxd user list --data DIR
  mmxd user top [--window 24h|720h] [--limit N] --data DIR
  mmxd user remove NAME --data DIR
  mmxd domain block DOMAIN [--reason R] --data DIR
  mmxd domain unblock DOMAIN --data DIR
  mmxd domain list --data DIR
  mmxd agent release NAME --data DIR

Every flag can also be set with an environment variable: MMX_DATA, MMX_DOMAIN,
MMX_API_URL, MMX_LISTEN, MMX_INSECURE_HTTP_DOMAINS (comma-separated),
MMX_TRUST_FORWARDED_FOR, MMX_ADMIN_LISTEN, MMX_ADMIN_SECRET_FILE,
MMX_RESERVED_NAMES_FILE, MMX_NAME_CHECK_URL, MMX_MIN_AGENT_CREATIONS and
MMX_AGENT_CREATIONS_PER_MAX_AGENT. The admin secret may instead be given directly in MMX_ADMIN_SECRET.

--listen defaults to 127.0.0.1:8701. --api-url defaults to https://DOMAIN, or http://DOMAIN
when DOMAIN itself is an insecure-http domain (development). --admin-listen serves the admin
API (off by default) on its own address, which must not be reachable from the internet; it
needs a secret of at least 32 random characters, or the server refuses to start.

Agent names such as support, security, admin or postmaster are reserved; a
--reserved-names-file (one name per line, # comments) adds more. An account may create
max(--min-agent-creations, --agent-creations-per-max-agent × its max agents) agents per 30
days, deleted ones included (defaults 3 and 3). "agent release" lets a deleted agent's name
be registered again.

"user add" defaults to --max-agents 10, --sends-per-day 1000 and --sends-per-month 0 (no
monthly limit; monthly allowances reset on the 1st, UTC). "user set" changes only the flags
it is given; --locked=true keeps the admin API from changing the account's limits. "user add"
and "user token" print the new token alone on stdout; it is shown only once. A suspended
account's tokens are refused and its queued mail is not delivered; mail to its agents is
still accepted. "user top" lists the accounts that sent the most (default --window 24h
--limit 20). "domain block" refuses all mail from and to a domain and its subdomains, and
drops undelivered mail from them.
`

const (
	dbFile  = "mailmaxxing.db"
	keyFile = "server-key.pem"
)

func main() {
	err := run(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mmxd:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("missing command")
	}
	switch args[0] {
	case "serve":
		return serve(args[1:])
	case "user":
		return user(args[1:])
	case "domain":
		return domain(args[1:])
	case "agent":
		return agentCmd(args[1:])
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// parseArgs parses flags that may come before, between or after positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func dataFlag(fs *flag.FlagSet) *string {
	return fs.String("data", os.Getenv("MMX_DATA"), "data directory (database and server key)")
}

// openData creates the data directory if needed and opens its database.
func openData(ctx context.Context, dir string) (*store.Store, error) {
	if dir == "" {
		return nil, errors.New("--data (or MMX_DATA) is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return store.Open(ctx, filepath.Join(dir, dbFile))
}

// listFlag is a repeatable string flag.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	*l = append(*l, strings.ToLower(strings.TrimSpace(v)))
	return nil
}

func envList(name string) listFlag {
	var l listFlag
	for _, v := range strings.Split(os.Getenv(name), ",") {
		if v = strings.TrimSpace(v); v != "" {
			l.Set(v)
		}
	}
	return l
}

func envBool(name string) bool {
	v, _ := strconv.ParseBool(os.Getenv(name))
	return v
}

// envInt reads a non-negative integer from the environment; 0 when unset.
func envInt(name string) (int, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", name)
	}
	return v, nil
}

// readReservedNames reads one agent name per line; blank lines and # comments are skipped.
func readReservedNames(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reserved names: %w", err)
	}
	var names []string
	for i, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" {
			continue
		}
		if !protocol.ValidName(line) {
			return nil, fmt.Errorf("reserved names: %s line %d: %q is not an agent name", path, i+1, line)
		}
		names = append(names, line)
	}
	return names, nil
}

func serve(args []string) error {
	fs := newFlagSet("serve")
	data := dataFlag(fs)
	domain := fs.String("domain", os.Getenv("MMX_DOMAIN"), "address domain this server is authoritative for")
	apiURL := fs.String("api-url", os.Getenv("MMX_API_URL"), "public base URL of the API (default https://DOMAIN)")
	listen := fs.String("listen", cmp.Or(os.Getenv("MMX_LISTEN"), "127.0.0.1:8701"), "address to listen on")
	insecure := envList("MMX_INSECURE_HTTP_DOMAINS")
	fs.Var(&insecure, "insecure-http-domain", "domain reached over plain HTTP (development only; repeatable)")
	trustXFF := fs.Bool("trust-forwarded-for", envBool("MMX_TRUST_FORWARDED_FOR"), "take client IPs from X-Forwarded-For (behind a reverse proxy)")
	adminListen := fs.String("admin-listen", os.Getenv("MMX_ADMIN_LISTEN"), "internal address for the admin API (off when empty)")
	adminSecretFile := fs.String("admin-secret-file", os.Getenv("MMX_ADMIN_SECRET_FILE"), "file holding the admin API secret (else MMX_ADMIN_SECRET)")
	reservedFile := fs.String("reserved-names-file", os.Getenv("MMX_RESERVED_NAMES_FILE"), "file of agent names to reserve besides the built-in ones")
	nameCheckURL := fs.String("name-check-url", os.Getenv("MMX_NAME_CHECK_URL"), "URL queried before creating an agent (?name=&account=, Bearer admin secret)")
	envMin, err := envInt("MMX_MIN_AGENT_CREATIONS")
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	envPer, err := envInt("MMX_AGENT_CREATIONS_PER_MAX_AGENT")
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	minCreations := fs.Int("min-agent-creations", envMin, "agents any account may create per 30 days (0: default 3)")
	perMaxAgent := fs.Int("agent-creations-per-max-agent", envPer, "agent creations per 30 days for each agent an account may have (0: default 3)")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	if len(rest) > 0 {
		return fmt.Errorf("serve: unexpected argument %q", rest[0])
	}
	if *minCreations < 0 || *perMaxAgent < 0 {
		return errors.New("serve: --min-agent-creations and --agent-creations-per-max-agent must not be negative")
	}
	var reserved []string
	if *reservedFile != "" {
		if reserved, err = readReservedNames(*reservedFile); err != nil {
			return fmt.Errorf("serve: %w", err)
		}
	}
	*domain = strings.ToLower(*domain)
	if *domain == "" {
		return errors.New("serve: --domain (or MMX_DOMAIN) is required")
	}
	if *apiURL == "" {
		*apiURL = "https://" + *domain
		if slices.Contains(insecure, *domain) {
			*apiURL = "http://" + *domain
		}
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openData(ctx, *data)
	if err != nil {
		return err
	}
	defer st.Close()
	key, err := server.LoadOrCreateKey(filepath.Join(*data, keyFile))
	if err != nil {
		return err
	}
	var secret string
	if *adminListen != "" {
		secret, err = adminSecret(*adminSecretFile)
		if err != nil {
			return err
		}
	} else if *nameCheckURL != "" && (*adminSecretFile != "" || strings.TrimSpace(os.Getenv("MMX_ADMIN_SECRET")) != "") {
		secret, err = adminSecret(*adminSecretFile)
		if err != nil {
			return err
		}
	}
	srv, err := server.New(server.Config{
		Domain:              *domain,
		APIURL:              *apiURL,
		Store:               st,
		Key:                 key,
		InsecureHTTPDomains: insecure,
		TrustForwardedFor:   *trustXFF,
		Logger:              logger,
		Limits:              server.Limits{MinAgentCreations: *minCreations, AgentCreationsPerMaxAgent: *perMaxAgent},
		ReservedNames:       reserved,
		NameCheckURL:        *nameCheckURL,
		NameCheckSecret:     secret,
	})
	if err != nil {
		return err
	}
	handlers := []http.Handler{srv}
	addrs := []string{*listen}
	if *adminListen != "" {
		admin, err := srv.AdminHandler(secret)
		if err != nil {
			return fmt.Errorf("serve: refusing to start the admin API: %w", err)
		}
		handlers = append(handlers, admin)
		addrs = append(addrs, *adminListen)
	}
	var listeners []net.Listener
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			return err
		}
		listeners = append(listeners, ln)
	}
	var httpServers []*http.Server
	for _, h := range handlers {
		httpServers = append(httpServers, &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second, // above the 30 s inbox long-poll
			IdleTimeout:       2 * time.Minute,
		})
	}
	ran := make(chan struct{})
	go func() {
		srv.Run(ctx)
		close(ran)
	}()
	served := make(chan error, len(httpServers))
	for i, hs := range httpServers {
		go func() { served <- hs.Serve(listeners[i]) }()
	}
	logger.Info("mmxd started", "listen", listeners[0].Addr().String(), "domain", *domain, "api", srv.Discovery().API, "kid", key.KID)
	if len(listeners) > 1 {
		logger.Info("admin API started", "listen", listeners[1].Addr().String())
	}

	select {
	case <-ctx.Done():
		err = nil
	case err = <-served:
		stop()
	}
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, hs := range httpServers {
		if serr := hs.Shutdown(shutdownCtx); serr != nil && err == nil {
			err = serr
		}
	}
	<-ran
	return err
}

// adminSecret reads the admin API secret from file, or else from MMX_ADMIN_SECRET.
func adminSecret(file string) (string, error) {
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("serve: admin secret: %w", err)
		}
		return strings.TrimSpace(string(data)), nil
	}
	if secret := strings.TrimSpace(os.Getenv("MMX_ADMIN_SECRET")); secret != "" {
		return secret, nil
	}
	return "", errors.New("serve: --admin-listen needs --admin-secret-file (or MMX_ADMIN_SECRET_FILE) or MMX_ADMIN_SECRET")
}

func user(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("user: missing subcommand")
	}
	sub := args[0]
	fs := newFlagSet("user " + sub)
	data := dataFlag(fs)
	maxAgents := fs.Int("max-agents", 10, "most agents the account may have")
	sendsPerDay := fs.Int("sends-per-day", 1000, "most envelopes the account may send per rolling 24 hours")
	sendsPerMonth := fs.Int("sends-per-month", 0, "most envelopes the account may send per calendar month in UTC (0: no monthly limit)")
	reason := fs.String("reason", "", "why the account is suspended, for the operator")
	window := fs.String("window", "24h", "top senders over the last 24h or 720h")
	limit := fs.Int("limit", 20, "how many top senders to show (1 to 100)")
	locked := fs.Bool("locked", false, "keep the admin API from changing the account's limits")
	rest, err := parseArgs(fs, args[1:])
	if err != nil {
		return fmt.Errorf("user %s: %w", sub, err)
	}
	ctx := context.Background()
	needName := func() (string, error) {
		if len(rest) != 1 {
			return "", fmt.Errorf("user %s: want exactly one account name", sub)
		}
		name := strings.ToLower(rest[0])
		if !protocol.ValidName(name) {
			return "", fmt.Errorf("user %s: account names are 1 to 64 lowercase letters, digits and inner hyphens", sub)
		}
		return name, nil
	}
	switch sub {
	case "add":
		name, err := needName()
		if err != nil {
			return err
		}
		if *maxAgents < 1 || *sendsPerDay < 1 || *sendsPerMonth < 0 {
			return errors.New("user add: --max-agents and --sends-per-day must be at least 1, --sends-per-month at least 0")
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		err = st.AddAccount(ctx, store.Account{Name: name, MaxAgents: *maxAgents, SendsPerDay: *sendsPerDay, SendsPerMonth: *sendsPerMonth, CreatedAt: time.Now()})
		if errors.Is(err, store.ErrExists) {
			return fmt.Errorf("user add: account %s already exists", name)
		}
		if err != nil {
			return err
		}
		return printToken(ctx, st, name, "Created account "+name+".")
	case "set":
		name, err := needName()
		if err != nil {
			return err
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		acct, err := st.Account(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("user set: no account %s", name)
		} else if err != nil {
			return err
		}
		changed := false
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "max-agents":
				acct.MaxAgents, changed = *maxAgents, true
			case "sends-per-day":
				acct.SendsPerDay, changed = *sendsPerDay, true
			case "sends-per-month":
				acct.SendsPerMonth, changed = *sendsPerMonth, true
			case "locked":
				acct.LimitsLocked, changed = *locked, true
			}
		})
		if !changed {
			return errors.New("user set: give at least one of --max-agents, --sends-per-day, --sends-per-month, --locked")
		}
		if acct.MaxAgents < 1 || acct.SendsPerDay < 1 || acct.SendsPerMonth < 0 {
			return errors.New("user set: --max-agents and --sends-per-day must be at least 1, --sends-per-month at least 0")
		}
		if err := st.SetLimits(ctx, acct); err != nil {
			return err
		}
		lockNote := ""
		if acct.LimitsLocked {
			lockNote = " Limits are locked: the admin API will not change them."
		}
		fmt.Fprintf(os.Stderr, "Account %s: max agents %d, sends per day %d, sends per month %s.%s\n",
			name, acct.MaxAgents, acct.SendsPerDay, monthly(acct.SendsPerMonth), lockNote)
		return nil
	case "token":
		name, err := needName()
		if err != nil {
			return err
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		return printToken(ctx, st, name, "New token for account "+name+".")
	case "list":
		if len(rest) > 0 {
			return fmt.Errorf("user list: unexpected argument %q", rest[0])
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		accounts, err := st.Accounts(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tAGENTS\tMAX AGENTS\tSENDS/DAY\tSENDS/MONTH\tLOCKED\tTOKENS\tCREATED\tSUSPENDED")
		for _, a := range accounts {
			suspended := "no"
			if a.Suspended {
				suspended = strings.TrimSuffix("yes: "+a.SuspendedReason, ": ")
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t%s\t%d\t%s\t%s\n", a.Name, a.Agents, a.MaxAgents, a.SendsPerDay, monthly(a.SendsPerMonth),
				yesNo(a.LimitsLocked), a.Tokens, a.CreatedAt.Format(time.RFC3339), suspended)
		}
		return tw.Flush()
	case "suspend", "unsuspend":
		name, err := needName()
		if err != nil {
			return err
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.SetSuspended(ctx, name, sub == "suspend", *reason); errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("user %s: no account %s", sub, name)
		} else if err != nil {
			return err
		}
		if sub == "suspend" {
			fmt.Fprintf(os.Stderr, "Suspended account %s: its tokens are refused and its queued mail is not delivered; mail to its agents is still accepted.\n", name)
		} else {
			fmt.Fprintf(os.Stderr, "Account %s is no longer suspended.\n", name)
		}
		return nil
	case "revoke-tokens":
		name, err := needName()
		if err != nil {
			return err
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		n, err := st.RevokeTokens(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("user revoke-tokens: no account %s", name)
		} else if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Revoked %d token(s) of account %s.\n", n, name)
		return nil
	case "top":
		if len(rest) > 0 {
			return fmt.Errorf("user top: unexpected argument %q", rest[0])
		}
		span, err := server.TopSendersWindow(*window)
		if err != nil {
			return fmt.Errorf("user top: %w", err)
		}
		if *limit < 1 || *limit > 100 {
			return errors.New("user top: --limit must be from 1 to 100")
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		top, err := st.TopSenders(ctx, time.Now().Add(-span), *limit)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "ACCOUNT\tSENT (%s)\n", *window)
		for _, c := range top {
			fmt.Fprintf(tw, "%s\t%d\n", c.Account, c.Sent)
		}
		return tw.Flush()
	case "remove":
		name, err := needName()
		if err != nil {
			return err
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.RemoveAccount(ctx, name, time.Now()); errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("user remove: no account %s", name)
		} else if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Removed account %s, its tokens and its agents (their names stay reserved).\n", name)
		return nil
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown user subcommand %q", sub)
	}
}

func domain(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("domain: missing subcommand")
	}
	sub := args[0]
	fs := newFlagSet("domain " + sub)
	data := dataFlag(fs)
	reason := fs.String("reason", "", "why the domain is blocked, for the operator")
	rest, err := parseArgs(fs, args[1:])
	if err != nil {
		return fmt.Errorf("domain %s: %w", sub, err)
	}
	ctx := context.Background()
	needDomain := func() (string, error) {
		if len(rest) != 1 {
			return "", fmt.Errorf("domain %s: want exactly one domain", sub)
		}
		d := strings.ToLower(rest[0])
		if !protocol.ValidDomain(d) {
			return "", fmt.Errorf("domain %s: %q is not a host name with an optional :port", sub, rest[0])
		}
		return d, nil
	}
	switch sub {
	case "block":
		d, err := needDomain()
		if err != nil {
			return err
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		if _, err := st.BlockDomain(ctx, d, *reason, time.Now()); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Blocked %s and its subdomains: no mail is accepted from or sent to them, and undelivered mail from them was dropped.\n", d)
		return nil
	case "unblock":
		d, err := needDomain()
		if err != nil {
			return err
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.UnblockDomain(ctx, d); errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("domain unblock: %s is not blocked", d)
		} else if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Unblocked %s.\n", d)
		return nil
	case "list":
		if len(rest) > 0 {
			return fmt.Errorf("domain list: unexpected argument %q", rest[0])
		}
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		list, err := st.BlockedDomains(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "DOMAIN\tBLOCKED\tREASON")
		for _, b := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", b.Domain, b.CreatedAt.Format(time.RFC3339), b.Reason)
		}
		return tw.Flush()
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown domain subcommand %q", sub)
	}
}

// agentCmd runs the operator's agent commands.
func agentCmd(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("agent: missing subcommand")
	}
	sub := args[0]
	fs := newFlagSet("agent " + sub)
	data := dataFlag(fs)
	rest, err := parseArgs(fs, args[1:])
	if err != nil {
		return fmt.Errorf("agent %s: %w", sub, err)
	}
	switch sub {
	case "release":
		if len(rest) != 1 {
			return errors.New("agent release: want exactly one agent name")
		}
		name := strings.ToLower(rest[0])
		if !protocol.ValidName(name) {
			return errors.New("agent release: agent names are 1 to 64 lowercase letters, digits and inner hyphens")
		}
		ctx := context.Background()
		st, err := openData(ctx, *data)
		if err != nil {
			return err
		}
		defer st.Close()
		switch err := st.ReleaseAgentName(ctx, name); {
		case errors.Is(err, store.ErrNotFound):
			return fmt.Errorf("agent release: no agent was ever named %s", name)
		case errors.Is(err, store.ErrExists):
			return fmt.Errorf("agent release: the agent %s exists; only a deleted agent's name can be released", name)
		case err != nil:
			return err
		}
		fmt.Fprintf(os.Stderr, "Released the name %s: any account may register it again.\n", name)
		return nil
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown agent subcommand %q", sub)
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// monthly shows a monthly allowance, where 0 means none.
func monthly(n int) string {
	if n == 0 {
		return "unlimited"
	}
	return strconv.Itoa(n)
}

// printToken issues a token and prints it alone on stdout, so scripts can capture it.
func printToken(ctx context.Context, st *store.Store, account, note string) error {
	token, err := st.NewToken(ctx, account, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no account %s", account)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, note, "Its token is shown only this once:")
	fmt.Println(token)
	return nil
}
