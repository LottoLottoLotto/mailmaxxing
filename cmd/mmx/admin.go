package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// AdminTokenEnv supplies the server admin token when --admin-token is not given.
const AdminTokenEnv = "MMX_ADMIN_TOKEN"

func (c *cli) adminCmd(ctx context.Context, args []string) error {
	f := c.flags()
	domainFlag := f.String("domain", "", "server domain to manage (default $MMX_DOMAIN)")
	adminToken := f.String("admin-token", "", "server admin token (default $"+AdminTokenEnv+")")
	maxAgents := f.Int("max-agents", 10, "max agents for `account add`")
	sendsPerDay := f.Int("sends-per-day", 500, "daily send limit for `account add`")
	reason := f.String("reason", "", "optional reason for `domain block`")
	insecure := f.insecureFlag()
	if err := c.parse(f, args, 1, 3); err != nil {
		return err
	}
	domain := strings.ToLower(strings.TrimSpace(*domainFlag))
	if domain == "" {
		domain = strings.ToLower(strings.TrimSpace(os.Getenv("MMX_DOMAIN")))
	}
	if domain == "" {
		return errors.New("no server domain: pass --domain <domain> or set MMX_DOMAIN")
	}
	if !protocol.ValidDomain(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}
	tok := strings.TrimSpace(*adminToken)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv(AdminTokenEnv))
	}
	if tok == "" {
		return errors.New("no admin token: pass --admin-token or set " + AdminTokenEnv)
	}

	in := c.useInsecure(*insecure)
	disc, err := client.Discover(ctx, c.hc, domain, in)
	if err != nil {
		return err
	}
	apiBase := strings.TrimRight(disc.API, "/")

	call := func(method, path string, reqBody any, dst any) error {
		var bodyReader io.Reader
		if reqBody != nil {
			b, err := json.Marshal(reqBody)
			if err != nil {
				return err
			}
			bodyReader = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, apiBase+path, bodyReader)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if reqBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := c.hc.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 2<<20))
		if res.StatusCode == http.StatusNoContent {
			return nil
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			var errObj struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal(raw, &errObj) == nil && errObj.Error.Message != "" {
				return fmt.Errorf("%s (%d): %s", errObj.Error.Code, res.StatusCode, errObj.Error.Message)
			}
			return fmt.Errorf("HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(raw)))
		}
		if dst != nil && len(raw) > 0 {
			return json.Unmarshal(raw, dst)
		}
		return nil
	}

	sub := f.args[0]
	switch sub {
	case "stats":
		if len(f.args) != 1 {
			return errUsage
		}
		var out struct {
			Domain         string `json:"domain"`
			API            string `json:"api"`
			Protocol       string `json:"protocol"`
			Accounts       int    `json:"accounts"`
			Agents         int    `json:"agents"`
			MailboxItems   int    `json:"mailboxItems"`
			BlockedDomains int    `json:"blockedDomains"`
			Outbox         struct {
				Queued    int `json:"queued"`
				Delivered int `json:"delivered"`
				Failed    int `json:"failed"`
			} `json:"outbox"`
		}
		if err := call(http.MethodGet, "/v0/admin/stats", nil, &out); err != nil {
			return err
		}
		if f.json {
			return c.printJSON(out)
		}
		fmt.Fprintf(c.stdout, "%s (%s)\n", out.Domain, out.Protocol)
		fmt.Fprintf(c.stdout, "  accounts:        %d\n", out.Accounts)
		fmt.Fprintf(c.stdout, "  agents:          %d\n", out.Agents)
		fmt.Fprintf(c.stdout, "  mailbox queued:  %d\n", out.MailboxItems)
		fmt.Fprintf(c.stdout, "  outbox:          %d queued, %d delivered, %d failed\n", out.Outbox.Queued, out.Outbox.Delivered, out.Outbox.Failed)
		fmt.Fprintf(c.stdout, "  blocked domains: %d\n", out.BlockedDomains)
		return nil

	case "account":
		if len(f.args) < 2 {
			return errors.New("usage: mmx admin account <add|list|revoke> [name]")
		}
		switch f.args[1] {
		case "list":
			var out struct {
				Accounts []struct {
					Name        string `json:"name"`
					MaxAgents   int    `json:"maxAgents"`
					SendsPerDay int    `json:"sendsPerDay"`
					Agents      int    `json:"agents"`
					Tokens      int    `json:"tokens"`
					CreatedAt   string `json:"createdAt"`
				} `json:"accounts"`
			}
			if err := call(http.MethodGet, "/v0/admin/accounts", nil, &out); err != nil {
				return err
			}
			if f.json {
				return c.printJSON(out)
			}
			if len(out.Accounts) == 0 {
				fmt.Fprintln(c.stdout, "no accounts yet")
				return nil
			}
			for _, a := range out.Accounts {
				fmt.Fprintf(c.stdout, "%s\tagents %d/%d\tsends/day %d\ttokens %d\n", clean(a.Name), a.Agents, a.MaxAgents, a.SendsPerDay, a.Tokens)
			}
			return nil
		case "add":
			if len(f.args) != 3 {
				return errors.New("usage: mmx admin account add <name> [--max-agents N] [--sends-per-day N]")
			}
			var out struct {
				Account string `json:"account"`
				Token   string `json:"token"`
				Domain  string `json:"domain"`
				API     string `json:"api"`
			}
			body := map[string]any{
				"name":        f.args[2],
				"maxAgents":   *maxAgents,
				"sendsPerDay": *sendsPerDay,
			}
			if err := call(http.MethodPost, "/v0/admin/accounts", body, &out); err != nil {
				return err
			}
			if f.json {
				return c.printJSON(out)
			}
			fmt.Fprintf(c.stdout, "account %s ready on %s\ntoken (shown once): %s\nnext: mmx login %s --token %q\n",
				clean(out.Account), clean(out.Domain), out.Token, clean(out.Domain), out.Token)
			return nil
		case "revoke":
			if len(f.args) != 3 {
				return errors.New("usage: mmx admin account revoke <name>")
			}
			var out struct {
				Account string `json:"account"`
				Revoked int    `json:"revoked"`
			}
			if err := call(http.MethodDelete, "/v0/admin/accounts/"+url.PathEscape(f.args[2])+"/tokens", nil, &out); err != nil {
				return err
			}
			if f.json {
				return c.printJSON(out)
			}
			fmt.Fprintf(c.stdout, "revoked %d token(s) for %s\n", out.Revoked, clean(out.Account))
			return nil
		default:
			return fmt.Errorf("unknown account action %q (use add, list or revoke)", f.args[1])
		}

	case "domain":
		if len(f.args) < 2 {
			return errors.New("usage: mmx admin domain <list|block|unblock> [domain]")
		}
		switch f.args[1] {
		case "list":
			var out struct {
				BlockedDomains []struct {
					Domain    string `json:"domain"`
					Reason    string `json:"reason"`
					CreatedAt string `json:"createdAt"`
				} `json:"blockedDomains"`
			}
			if err := call(http.MethodGet, "/v0/admin/blocked-domains", nil, &out); err != nil {
				return err
			}
			if f.json {
				return c.printJSON(out)
			}
			if len(out.BlockedDomains) == 0 {
				fmt.Fprintln(c.stdout, "no blocked domains")
				return nil
			}
			for _, d := range out.BlockedDomains {
				if d.Reason != "" {
					fmt.Fprintf(c.stdout, "%s\t%s\n", clean(d.Domain), clean(d.Reason))
				} else {
					fmt.Fprintln(c.stdout, clean(d.Domain))
				}
			}
			return nil
		case "block":
			if len(f.args) != 3 {
				return errors.New("usage: mmx admin domain block <domain> [--reason TEXT]")
			}
			target := strings.ToLower(strings.TrimSpace(f.args[2]))
			var out map[string]any
			if err := call(http.MethodPut, "/v0/admin/blocked-domains/"+url.PathEscape(target), map[string]any{"reason": *reason}, &out); err != nil {
				return err
			}
			if f.json {
				return c.printJSON(out)
			}
			fmt.Fprintf(c.stdout, "blocked domain %s on %s\n", clean(target), clean(domain))
			return nil
		case "unblock":
			if len(f.args) != 3 {
				return errors.New("usage: mmx admin domain unblock <domain>")
			}
			target := strings.ToLower(strings.TrimSpace(f.args[2]))
			if err := call(http.MethodDelete, "/v0/admin/blocked-domains/"+url.PathEscape(target), nil, nil); err != nil {
				return err
			}
			if f.json {
				return c.printJSON(map[string]any{"domain": target, "blocked": false})
			}
			fmt.Fprintf(c.stdout, "unblocked domain %s on %s\n", clean(target), clean(domain))
			return nil
		default:
			return fmt.Errorf("unknown domain action %q (use list, block or unblock)", f.args[1])
		}

	default:
		return fmt.Errorf("unknown admin subcommand %q (use stats, account or domain)", sub)
	}
}
