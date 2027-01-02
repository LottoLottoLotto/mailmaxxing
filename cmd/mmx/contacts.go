package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

func (c *cli) knock(ctx context.Context, args []string) error {
	f := c.flags()
	insecure := f.insecureFlag()
	if err := c.parse(f, args, 1, -1); err != nil {
		return err
	}
	in := c.useInsecure(*insecure)
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	a.Insecure = in
	note := strings.Join(f.args[1:], " ")
	id, err := a.KnockWithNote(ctx, f.args[0], note)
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
	Fingerprint string `json:"fingerprint"`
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
		list = append(list, requestView{Address: addr, Request: r, Fingerprint: r.Fingerprint(addr)})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ReceivedAt.Before(list[j].ReceivedAt) })
	if f.json {
		return c.printJSON(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(c.stdout, "no pending knocks (mmx sync fetches new mail)")
	}
	for _, r := range list {
		fmt.Fprintf(c.stdout, "%s\tknocked %s\tfingerprint %s\n", r.Address, localTime(r.ReceivedAt), orDash(r.Fingerprint))
		if r.Intro != "" {
			fmt.Fprintf(c.stdout, "  note: %s\n", clean(r.Intro))
		}
	}
	return nil
}

func (c *cli) accept(ctx context.Context, args []string) error {
	f := c.flags()
	route := f.String("route", mailbot.RouteNotify, "how to handle mail from this contact: notify, answer or escalate")
	confirmHuman := f.Bool("confirm-human", false, "confirm explicit human approval when running inside an agent harness")
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	if err := requireHumanOperator("accept", *confirmHuman); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	contact, err := a.Accept(ctx, f.args[0], *route)
	if err != nil {
		return err
	}
	addr, _ := protocol.ParseAddress(f.args[0])
	fp := contact.Fingerprint(addr.String())
	return c.doneWith(f, map[string]any{"address": addr.String(), "route": *route, "fingerprint": fp},
		"accepted %s (route %s)\nfingerprint %s", addr, *route, fp)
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
	Address            string    `json:"address"`
	Server             string    `json:"server,omitempty"` // state at the home server: allowed or blocked
	Route              string    `json:"route,omitempty"`
	RawToModel         bool      `json:"rawToModel,omitempty"`
	PublicKey          string    `json:"publicKey,omitempty"`
	Fingerprint        string    `json:"fingerprint,omitempty"`
	PinnedAt           time.Time `json:"pinnedAt,omitzero"`
	PendingKey         string    `json:"pendingKey,omitempty"`
	PendingFingerprint string    `json:"pendingFingerprint,omitempty"`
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
		v.Fingerprint, v.PendingFingerprint = lc.Fingerprint(addr), lc.PendingFingerprint(addr)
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
		switch {
		case v.Fingerprint != "":
			line += "\tfingerprint " + v.Fingerprint + " pinned " + localTime(v.PinnedAt)
		case v.PublicKey != "":
			line += "\tkey " + v.PublicKey + " pinned " + localTime(v.PinnedAt) + ", no encryption key (knock again)"
		}
		switch {
		case v.PendingFingerprint != "":
			line += "\tKEYS CHANGED to fingerprint " + v.PendingFingerprint + " (mmx trust " + v.Address + ")"
		case v.PendingKey != "":
			line += "\tKEY CHANGED to agent key " + v.PendingKey + " (mmx trust " + v.Address + ")"
		}
		fmt.Fprintln(c.stdout, clean(line)) // address and state come from the server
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
	confirmHuman := f.Bool("confirm-human", false, "confirm explicit human approval when running inside an agent harness")
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	if err := requireHumanOperator("trust", *confirmHuman); err != nil {
		return err
	}
	b, err := c.bot(f)
	if err != nil {
		return err
	}
	contact, results, err := b.Trust(ctx, f.args[0])
	if err != nil && results == nil {
		return err
	}
	addr, _ := protocol.ParseAddress(f.args[0])
	fp := contact.Fingerprint(addr.String())
	if results == nil {
		results = []mailbot.Result{}
	}
	if perr := c.doneWith(f, map[string]any{"address": addr.String(), "publicKey": contact.PublicKey, "fingerprint": fp, "replayed": results},
		"%s: pinned agent key %s\nfingerprint %s", addr, contact.PublicKey, orDash(fp)); perr != nil {
		return perr
	}
	if !f.json {
		for _, r := range results {
			c.printResult(r)
		}
	}
	return err
}

func (c *cli) fingerprint(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 0, 1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	addr, fp := a.Address.String(), a.Fingerprint()
	if len(f.args) == 1 {
		peer, err := protocol.ParseAddress(f.args[0])
		if err != nil {
			return err
		}
		addr = peer.String()
		if fp, err = a.ContactFingerprint(addr); err != nil {
			return err
		}
	}
	if f.json {
		return c.printJSON(map[string]string{"address": addr, "fingerprint": fp})
	}
	fmt.Fprintf(c.stdout, "%s\t%s\n", addr, fp)
	return nil
}

// done reports a successful action as a sentence, or as {"ok": true, "message": …}.
func (c *cli) done(f *flags, format string, args ...any) error {
	return c.doneWith(f, nil, format, args...)
}

// doneWith is done with extra fields in the JSON form.
func (c *cli) doneWith(f *flags, fields map[string]any, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if f.json {
		out := map[string]any{"ok": true, "message": msg}
		for k, v := range fields {
			out[k] = v
		}
		return c.printJSON(out)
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
