package main

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
)

func (c *cli) knock(ctx context.Context, args []string) error {
	f := c.flags()
	insecure := f.insecureFlag()
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	a.Insecure = client.ParseInsecure(*insecure)
	id, err := a.Knock(ctx, f.args[0])
	if err != nil {
		return err
	}
	if f.json {
		return c.printJSON(map[string]string{"id": id})
	}
	fmt.Fprintln(c.stdout, id)
	return nil
}

type requestView struct {
	Address string `json:"address"`
	mailbot.Request
}

func (c *cli) requests(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	st, err := a.Store.Load()
	if err != nil {
		return err
	}
	list := []requestView{}
	for addr, r := range st.Requests {
		list = append(list, requestView{Address: addr, Request: r})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ReceivedAt.Before(list[j].ReceivedAt) })
	if f.json {
		return c.printJSON(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(c.stdout, "no pending knocks (mmx sync fetches new mail)")
	}
	for _, r := range list {
		fmt.Fprintf(c.stdout, "%s\tknocked %s\tkey %s\n", r.Address, localTime(r.ReceivedAt), r.PublicKey)
	}
	return nil
}

func (c *cli) accept(ctx context.Context, args []string) error {
	f := c.flags()
	route := f.String("route", mailbot.RouteNotify, "how to handle mail from this contact: notify, answer or escalate")
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	if err := a.Accept(ctx, f.args[0], *route); err != nil {
		return err
	}
	return c.done(f, "accepted %s (route %s)", f.args[0], *route)
}

func (c *cli) decline(ctx context.Context, args []string) error {
	f := c.flags()
	block := f.Bool("block", false, "also block the sender")
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	if err := a.Decline(ctx, f.args[0], *block); err != nil {
		return err
	}
	if *block {
		return c.done(f, "declined and blocked %s", f.args[0])
	}
	return c.done(f, "declined %s", f.args[0])
}

type contactView struct {
	Address    string    `json:"address"`
	Server     string    `json:"server,omitempty"` // state at the home server: allowed or blocked
	Route      string    `json:"route,omitempty"`
	RawToModel bool      `json:"rawToModel,omitempty"`
	PublicKey  string    `json:"publicKey,omitempty"`
	PinnedAt   time.Time `json:"pinnedAt,omitzero"`
	PendingKey string    `json:"pendingKey,omitempty"`
}

type knockView struct {
	To     string    `json:"to"`
	ID     string    `json:"id"`
	SentAt time.Time `json:"sentAt"`
}

func (c *cli) contacts(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	server, err := a.API.Contacts(ctx, a.Address.Name)
	if err != nil {
		return err
	}
	st, err := a.Store.Load()
	if err != nil {
		return err
	}
	byAddr := map[string]*contactView{}
	view := func(addr string) *contactView {
		if byAddr[addr] == nil {
			byAddr[addr] = &contactView{Address: addr}
		}
		return byAddr[addr]
	}
	for _, sc := range server.Contacts {
		view(sc.Address).Server = sc.State
	}
	for addr, lc := range st.Contacts {
		v := view(addr)
		v.PublicKey, v.PinnedAt, v.PendingKey = lc.PublicKey, lc.PinnedAt, lc.PendingKey
		if !lc.Blocked {
			v.Route, v.RawToModel = lc.Route, lc.RawToModel
		}
	}
	list := []contactView{}
	for _, v := range byAddr {
		list = append(list, *v)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Address < list[j].Address })
	knocks := []knockView{}
	for addr, k := range st.Knocks {
		knocks = append(knocks, knockView{To: addr, ID: k.ID, SentAt: k.SentAt})
	}
	sort.Slice(knocks, func(i, j int) bool { return knocks[i].SentAt.Before(knocks[j].SentAt) })

	if f.json {
		return c.printJSON(map[string]any{"contacts": list, "outstandingKnocks": knocks})
	}
	if len(list) == 0 && len(knocks) == 0 {
		fmt.Fprintln(c.stdout, "no contacts yet; knock to ask someone, or accept a knock (mmx requests)")
	}
	for _, v := range list {
		line := v.Address + "\t" + orDash(v.Server) + "\t" + orDash(v.Route)
		if v.RawToModel {
			line += " (raw)"
		}
		if v.PublicKey != "" {
			line += "\tkey " + v.PublicKey + " pinned " + localTime(v.PinnedAt)
		}
		if v.PendingKey != "" {
			line += "\tKEY CHANGED to " + v.PendingKey + " (mmx trust " + v.Address + ")"
		}
		fmt.Fprintln(c.stdout, line)
	}
	for _, k := range knocks {
		fmt.Fprintf(c.stdout, "%s\tknocked %s, waiting for accept\n", k.To, localTime(k.SentAt))
	}
	return nil
}

func (c *cli) route(ctx context.Context, args []string) error {
	f := c.flags()
	raw := f.Bool("raw", false, "let the answer model see the message text, not only the receptionist's summary")
	if err := c.parse(f, args, 2, 2); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	if err := a.SetRoute(f.args[0], f.args[1], *raw); err != nil {
		return err
	}
	if *raw {
		return c.done(f, "%s: route %s, raw text to the model", f.args[0], f.args[1])
	}
	return c.done(f, "%s: route %s", f.args[0], f.args[1])
}

func (c *cli) block(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	if err := a.Block(ctx, f.args[0]); err != nil {
		return err
	}
	return c.done(f, "blocked %s", f.args[0])
}

func (c *cli) unblock(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	if err := a.Unblock(ctx, f.args[0]); err != nil {
		return err
	}
	return c.done(f, "unblocked %s; knock to talk again", f.args[0])
}

func (c *cli) trust(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	key, err := a.Trust(f.args[0])
	if err != nil {
		return err
	}
	return c.done(f, "%s: pinned key %s", f.args[0], key)
}

// done reports a successful action as a sentence, or as {"ok": true, "message": …}.
func (c *cli) done(f *flags, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if f.json {
		return c.printJSON(map[string]any{"ok": true, "message": msg})
	}
	fmt.Fprintln(c.stdout, msg)
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func localTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}
