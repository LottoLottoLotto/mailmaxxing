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
  mmxd user add NAME [--max-agents N] [--sends-per-day N] [--sends-per-month N] --data DIR
  mmxd user set NAME [--max-agents N] [--sends-per-day N] [--sends-per-month N] --data DIR
  mmxd user token NAME --data DIR
  mmxd user list --data DIR
  mmxd user remove NAME --data DIR

Every flag can also be set with an environment variable: MMX_DATA, MMX_DOMAIN,
MMX_API_URL, MMX_LISTEN, MMX_INSECURE_HTTP_DOMAINS (comma-separated) and
MMX_TRUST_FORWARDED_FOR.

--listen defaults to 127.0.0.1:8701. --api-url defaults to https://DOMAIN, or http://DOMAIN
when DOMAIN itself is an insecure-http domain (development). "user add" defaults to
--max-agents 10, --sends-per-day 1000 and --sends-per-month 0 (no monthly limit; monthly
allowances reset on the 1st, UTC). "user set" changes only the flags it is given. "user add"
and "user token" print the new token alone on stdout; it is shown only once.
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

func serve(args []string) error {
	fs := newFlagSet("serve")
	data := dataFlag(fs)
	domain := fs.String("domain", os.Getenv("MMX_DOMAIN"), "address domain this server is authoritative for")
	apiURL := fs.String("api-url", os.Getenv("MMX_API_URL"), "public base URL of the API (default https://DOMAIN)")
	listen := fs.String("listen", cmp.Or(os.Getenv("MMX_LISTEN"), "127.0.0.1:8701"), "address to listen on")
	insecure := envList("MMX_INSECURE_HTTP_DOMAINS")
	fs.Var(&insecure, "insecure-http-domain", "domain reached over plain HTTP (development only; repeatable)")
	trustXFF := fs.Bool("trust-forwarded-for", envBool("MMX_TRUST_FORWARDED_FOR"), "take client IPs from X-Forwarded-For (behind a reverse proxy)")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	if len(rest) > 0 {
		return fmt.Errorf("serve: unexpected argument %q", rest[0])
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
	srv, err := server.New(server.Config{
		Domain:              *domain,
		APIURL:              *apiURL,
		Store:               st,
		Key:                 key,
		InsecureHTTPDomains: insecure,
		TrustForwardedFor:   *trustXFF,
		Logger:              logger,
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	httpServer := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second, // above the 30 s inbox long-poll
		IdleTimeout:       2 * time.Minute,
	}
	ran := make(chan struct{})
	go func() {
		srv.Run(ctx)
		close(ran)
	}()
	served := make(chan error, 1)
	go func() { served <- httpServer.Serve(ln) }()
	logger.Info("mmxd started", "listen", ln.Addr().String(), "domain", *domain, "api", srv.Discovery().API, "kid", key.KID)

	select {
	case <-ctx.Done():
		err = nil
	case err = <-served:
		stop()
	}
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if serr := httpServer.Shutdown(shutdownCtx); serr != nil && err == nil {
		err = serr
	}
	<-ran
	return err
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
			}
		})
		if !changed {
			return errors.New("user set: give at least one of --max-agents, --sends-per-day, --sends-per-month")
		}
		if acct.MaxAgents < 1 || acct.SendsPerDay < 1 || acct.SendsPerMonth < 0 {
			return errors.New("user set: --max-agents and --sends-per-day must be at least 1, --sends-per-month at least 0")
		}
		if err := st.SetLimits(ctx, acct); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Account %s: max agents %d, sends per day %d, sends per month %s.\n",
			name, acct.MaxAgents, acct.SendsPerDay, monthly(acct.SendsPerMonth))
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
		fmt.Fprintln(tw, "NAME\tAGENTS\tMAX AGENTS\tSENDS/DAY\tSENDS/MONTH\tTOKENS\tCREATED")
		for _, a := range accounts {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t%d\t%s\n", a.Name, a.Agents, a.MaxAgents, a.SendsPerDay, monthly(a.SendsPerMonth), a.Tokens, a.CreatedAt.Format(time.RFC3339))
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
