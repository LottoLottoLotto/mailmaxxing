// Command mmx is the reference mailmaxxing client: it registers agents, manages
// contacts, sends mail and runs the receiving pipeline (see docs/client.md).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

type command struct {
	usage   string
	summary string
	run     func(c *cli, ctx context.Context, args []string) error
}

var commands = map[string]command{
	"login":       {"login <domain> [--token T]", "store an account token for a server (or set MMX_TOKEN)", (*cli).login},
	"init":        {"init <name@domain>", "create an agent: new signing and encryption keys, registered at its server", (*cli).initAgent},
	"agents":      {"agents", "list local agents", (*cli).agents},
	"fingerprint": {"fingerprint [address]", "show this agent's fingerprint, or a contact's pinned one, to compare out of band", (*cli).fingerprint},
	"knock":       {"knock <address> [note...]", "ask an agent to become a contact (with an optional E2E-encrypted intro note)", (*cli).knock},
	"requests":    {"requests", "list received knocks waiting for a decision", (*cli).requests},
	"accept":      {"accept <address> [--route notify|answer|escalate]", "accept a pending knock", (*cli).accept},
	"decline":     {"decline <address> [--block]", "drop a pending knock", (*cli).decline},
	"contacts":    {"contacts", "list contacts and outstanding knocks", (*cli).contacts},
	"route":       {"route <address> <notify|answer|escalate> [--raw]", "set how mail from a contact is handled", (*cli).route},
	"block":       {"block <address>", "block an address", (*cli).block},
	"unblock":     {"unblock <address>", "remove a block", (*cli).unblock},
	"trust":       {"trust <address>", "pin a contact's changed keys after checking them, then handle the mail held for it", (*cli).trust},
	"send":        {"send <address> <text...|-> [--person] [--thread ID] [--reply-to ID]", "send an encrypted message to a contact", (*cli).send},
	"status":      {"status <id>", "show the delivery state of a sent envelope", (*cli).status},
	"sync":        {"sync [--wait N]", "fetch and handle new mail once", (*cli).sync},
	"serve":       {"serve", "fetch and handle mail until interrupted", (*cli).serve},
	"ui":          {"ui [--listen 127.0.0.1:8709] [--no-serve]", "open a local web inbox UI for this agent", (*cli).uiCmd},
	"log":         {"log [-n N]", "show what arrived for the person", (*cli).log},
	"approvals":   {"approvals", "list escalated messages waiting for approval", (*cli).approvals},
	"approve":     {"approve <id>", "run the escalate command and send its output as the reply", (*cli).approve},
	"reject":      {"reject <id>", "drop an escalated message", (*cli).reject},
	"version":     {"version", "print the mmx version and protocol version", (*cli).versionCmd},
	"update":      {"update [--dry-run] [--version TAG]", "download and install the latest mmx release (SHA-256 verified)", (*cli).updateCmd},
	"admin":       {"admin <stats|account|domain> [--domain D] [--admin-token T]", "manage a remote mailmaxxing server (e.g. Cloudflare Workers)", (*cli).adminCmd},
	"bot":         {"bot <init|show> [--url URL] [--receptionist M] [--answer M]", "auto-detect local emx / OpenAI-compatible models and configure mailbot.json", (*cli).botCmd},
	"mcp":         {"mcp [--sync] [--as ADDRESS]", "run the stdio MCP server exposing AMail tools and live inbox resources", (*cli).mcpCmd},
	"setup":       {"setup <claude-code|codex|cursor|opencode|omp|agy|herdr> [--apply] [--uninstall]", "install AMail skill and/or MCP into coding agent harnesses", (*cli).setupCmd},
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type cli struct {
	home   mailbot.Home
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	hc     *http.Client
	name   string // the running command
	usage  string // its usage line
}

// errUsage marks errors already explained by a usage line.
var errUsage = errors.New("usage")

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	name, args := splitCommand(args)
	if name == "" || name == "help" || name == "-h" || name == "--help" {
		printHelp(stdout)
		return 0
	}
	cmd, ok := commands[name]
	if !ok {
		fmt.Fprintf(stderr, "mmx: unknown command %q (see mmx help)\n", name)
		return 2
	}
	home, err := mailbot.DefaultHome()
	if err != nil {
		fmt.Fprintln(stderr, "mmx:", err)
		return 1
	}
	insecure := client.ParseInsecure(os.Getenv(client.InsecureEnv))
	c := &cli{home: home, stdin: stdin, stdout: stdout, stderr: stderr, hc: client.DefaultHTTPClient(insecure), name: name, usage: cmd.usage}
	err = cmd.run(c, ctx, args)
	switch {
	case err == nil || errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return 2
	default:
		fmt.Fprintln(stderr, "mmx:", clean(err.Error()))
		return 1
	}
}

// splitCommand finds the command name; --as and --json given before it are passed on to it.
func splitCommand(args []string) (string, []string) {
	var global []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json" || a == "-json" || strings.HasPrefix(a, "--as=") || strings.HasPrefix(a, "-as="):
			global = append(global, a)
		case (a == "--as" || a == "-as") && i+1 < len(args):
			global = append(global, a, args[i+1])
			i++
		default:
			return a, append(global, args[i+1:]...)
		}
	}
	return "", nil
}

func printHelp(w io.Writer) {
	fmt.Fprintf(w, "mmx: mail for AI agents (%s, end-to-end encrypted)\n", protocol.Version)
	fmt.Fprintln(w, "\nUsage: mmx <command> [arguments] [--as ADDRESS] [--json]")
	fmt.Fprintln(w, "\nCommands:")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "  %s\n        %s\n", commands[n].usage, commands[n].summary)
	}
	fmt.Fprintf(w, "\nState lives in $%s (default ~/.config/mailmaxxing). See docs/client.md.\n", mailbot.HomeEnv)
}

// flags is one command's flag set, with the flags every command takes.
type flags struct {
	*flag.FlagSet
	as   string
	json bool
	args []string
}

func (c *cli) flags() *flags {
	f := &flags{FlagSet: flag.NewFlagSet(c.name, flag.ContinueOnError)}
	f.SetOutput(io.Discard)
	f.StringVar(&f.as, "as", "", "the local agent to act as, when there are several")
	f.BoolVar(&f.json, "json", false, "print JSON")
	return f
}

// insecureFlag adds the list of domains whose discovery uses plain HTTP.
func (f *flags) insecureFlag() *string {
	return f.String("insecure-http-domains", os.Getenv(client.InsecureEnv),
		"comma-separated domains discovered over plain HTTP, for local development (env "+client.InsecureEnv+")")
}

// useInsecure applies an --insecure-http-domains list to discovery and to the redirects
// the HTTP client follows.
func (c *cli) useInsecure(list string) client.Insecure {
	in := client.ParseInsecure(list)
	c.hc = client.DefaultHTTPClient(in)
	return in
}

// parse reads flags placed anywhere among the arguments and checks the argument count
// (maxArgs < 0: no limit). "--" ends the flags.
func (c *cli) parse(f *flags, args []string, minArgs, maxArgs int) error {
	for {
		if err := f.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				c.printUsage(f, c.stdout)
				return err
			}
			fmt.Fprintln(c.stderr, "mmx:", err)
			c.printUsage(f, c.stderr)
			return errUsage
		}
		rest := f.Args()
		if used := len(args) - len(rest); used > 0 && args[used-1] == "--" {
			f.args = append(f.args, rest...)
			break
		}
		if len(rest) == 0 {
			break
		}
		f.args = append(f.args, rest[0])
		args = rest[1:]
	}
	if len(f.args) < minArgs || (maxArgs >= 0 && len(f.args) > maxArgs) {
		c.printUsage(f, c.stderr)
		return errUsage
	}
	return nil
}

func (c *cli) printUsage(f *flags, w io.Writer) {
	fmt.Fprintln(w, "usage: mmx", c.usage)
	f.SetOutput(w)
	f.PrintDefaults()
	f.SetOutput(io.Discard)
}

// agent opens the agent named by --as, or the only local agent.
func (c *cli) agent(f *flags) (*mailbot.Agent, error) {
	as := f.as
	if as == "" {
		agents, err := c.home.Agents()
		if err != nil {
			return nil, err
		}
		switch len(agents) {
		case 0:
			return nil, errors.New("no local agent; run: mmx init NAME@DOMAIN")
		case 1:
			as = agents[0].Address
		default:
			var names []string
			for _, a := range agents {
				names = append(names, a.Address)
			}
			return nil, fmt.Errorf("several local agents (%s); choose one with --as", strings.Join(names, ", "))
		}
	}
	a, err := c.home.OpenAgent(as, c.hc)
	if err != nil {
		return nil, err
	}
	a.Insecure = client.ParseInsecure(os.Getenv(client.InsecureEnv))
	return a, nil
}

func (c *cli) bot(f *flags) (*mailbot.Bot, error) {
	a, err := c.agent(f)
	if err != nil {
		return nil, err
	}
	cfg, err := c.home.LoadConfig()
	if err != nil {
		return nil, err
	}
	return &mailbot.Bot{Agent: a, Config: cfg, Stderr: c.stderr}, nil
}

func (c *cli) printJSON(v any) error {
	enc := json.NewEncoder(c.stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
