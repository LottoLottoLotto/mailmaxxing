package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// TokenEnv supplies the token for login when --token is not given.
const TokenEnv = "MMX_TOKEN"

func (c *cli) login(ctx context.Context, args []string) error {
	f := c.flags()
	token := f.String("token", "", "account token from the server operator (default $"+TokenEnv+")")
	insecure := f.insecureFlag()
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	domain := strings.ToLower(f.args[0])
	if !protocol.ValidDomain(domain) {
		return fmt.Errorf("invalid domain %q", f.args[0])
	}
	if *token == "" {
		*token = os.Getenv(TokenEnv)
	}
	if *token == "" {
		return errors.New("no token: pass --token or set " + TokenEnv)
	}
	disc, err := client.Discover(ctx, c.hc, domain, client.ParseInsecure(*insecure))
	if err != nil {
		return err
	}
	agents, err := client.New(disc.API, *token, c.hc).Agents(ctx)
	if client.IsStatus(err, http.StatusUnauthorized) {
		return fmt.Errorf("%s rejected the token", domain)
	}
	if err != nil {
		return err
	}
	if err := c.home.SetToken(domain, *token); err != nil {
		return err
	}
	if f.json {
		if agents == nil {
			agents = []protocol.Agent{}
		}
		return c.printJSON(map[string]any{"domain": domain, "api": disc.API, "agents": agents})
	}
	fmt.Fprintf(c.stdout, "logged in to %s (%s); the account has %d agent(s)\n", domain, disc.API, len(agents))
	return nil
}

func (c *cli) initAgent(ctx context.Context, args []string) error {
	f := c.flags()
	insecure := f.insecureFlag()
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	info, err := c.home.Init(ctx, c.hc, f.args[0], client.ParseInsecure(*insecure))
	if err != nil {
		return err
	}
	if f.json {
		return c.printJSON(info)
	}
	fmt.Fprintf(c.stdout, "created %s\npublic key %s\n", info.Address, info.PublicKey)
	return nil
}

func (c *cli) agents(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	agents, err := c.home.Agents()
	if err != nil {
		return err
	}
	if f.json {
		if agents == nil {
			return c.printJSON([]any{})
		}
		return c.printJSON(agents)
	}
	if len(agents) == 0 {
		fmt.Fprintln(c.stdout, "no local agents; run: mmx init NAME@DOMAIN")
	}
	for _, a := range agents {
		fmt.Fprintf(c.stdout, "%s\t%s\n", a.Address, a.API)
	}
	return nil
}
