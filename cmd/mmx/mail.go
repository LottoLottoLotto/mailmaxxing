package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

func (c *cli) send(ctx context.Context, args []string) error {
	f := c.flags()
	person := f.Bool("person", false, "for the recipient's person: their models must not see it")
	thread := f.String("thread", "", "continue this thread (default: start a new one)")
	replyTo := f.String("reply-to", "", "the envelope id this message answers")
	if err := c.parse(f, args, 2, -1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	text := strings.Join(f.args[1:], " ")
	if text == "-" {
		data, err := io.ReadAll(io.LimitReader(c.stdin, protocol.MaxEnvelopeBytes+1))
		if err != nil {
			return err
		}
		text = strings.TrimRight(string(data), "\r\n")
	}
	sent, err := a.Send(ctx, f.args[0], text, mailbot.SendOptions{
		Person: *person, ThreadID: strings.ToLower(*thread), InReplyTo: strings.ToLower(*replyTo),
	})
	if err != nil {
		return err
	}
	if f.json {
		return c.printJSON(map[string]string{"id": sent.Envelope.ID, "threadId": sent.Content.ThreadID, "to": sent.Envelope.To})
	}
	fmt.Fprintln(c.stdout, sent.Envelope.ID)
	return nil
}

func (c *cli) status(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	st, err := a.Status(ctx, strings.ToLower(f.args[0]))
	if err != nil {
		return err
	}
	if f.json {
		return c.printJSON(st)
	}
	fmt.Fprintln(c.stdout, clean(fmt.Sprintf("%s %s to %s: %s after %d attempt(s), updated %s",
		st.Kind, st.ID, st.To, st.Status, st.Attempts, localTime(st.UpdatedAt))))
	if st.LastError != "" {
		fmt.Fprintln(c.stdout, "last error:", clean(st.LastError))
	}
	return nil
}

func applyNotifyFlags(cfg *mailbot.Config, onNotify, wakeHerdr string, herdrToast bool) {
	onNotify = strings.TrimSpace(onNotify)
	wakeHerdr = strings.TrimSpace(wakeHerdr)
	if onNotify == "" && wakeHerdr == "" && !herdrToast {
		return
	}
	if cfg.Notify == nil {
		cfg.Notify = &mailbot.NotifyConfig{}
	}
	if onNotify != "" {
		cfg.Notify.Command = []string{"sh", "-c", onNotify}
	}
	if wakeHerdr != "" {
		cfg.Notify.HerdrAgent = wakeHerdr
	}
	if herdrToast {
		cfg.Notify.HerdrToast = true
	}
}

func (c *cli) sync(ctx context.Context, args []string) error {
	f := c.flags()
	wait := f.Int("wait", 0, fmt.Sprintf("seconds to wait for new mail (0-%d)", client.MaxWait))
	onNotify := f.String("on-notify", "", "shell command to invoke with safe MMX_EVENT_* env vars when actionable mail arrives")
	wakeHerdr := f.String("wake-herdr", "", "Herdr agent pane target to wake when actionable mail arrives")
	herdrToast := f.Bool("herdr-toast", false, "show a Herdr desktop/workspace notification when actionable mail arrives")
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	if *wait < 0 || *wait > client.MaxWait {
		return fmt.Errorf("--wait must be 0 to %d", client.MaxWait)
	}
	b, err := c.bot(f)
	if err != nil {
		return err
	}
	applyNotifyFlags(&b.Config, *onNotify, *wakeHerdr, *herdrToast)
	results, err := b.Sync(ctx, *wait)
	if f.json {
		if results == nil {
			results = []mailbot.Result{}
		}
		if perr := c.printJSON(results); perr != nil {
			return perr
		}
	} else {
		for _, r := range results {
			c.printResult(r)
		}
		if err == nil && len(results) == 0 {
			fmt.Fprintln(c.stdout, "no new mail")
		}
	}
	return err
}

func (c *cli) serve(ctx context.Context, args []string) error {
	f := c.flags()
	onNotify := f.String("on-notify", "", "shell command to invoke with safe MMX_EVENT_* env vars when actionable mail arrives")
	wakeHerdr := f.String("wake-herdr", "", "Herdr agent pane target to wake when actionable mail arrives")
	herdrToast := f.Bool("herdr-toast", false, "show a Herdr desktop/workspace notification when actionable mail arrives")
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	b, err := c.bot(f)
	if err != nil {
		return err
	}
	applyNotifyFlags(&b.Config, *onNotify, *wakeHerdr, *herdrToast)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(c.stderr, "mmx: serving %s (Ctrl-C to stop)\n", b.Agent.Address)
	enc := json.NewEncoder(c.stdout)
	b.Serve(ctx, func(r mailbot.Result, err error) {
		switch {
		case err != nil:
			fmt.Fprintln(c.stderr, "mmx:", clean(err.Error()))
		case f.json:
			enc.Encode(r)
		default:
			c.printResult(r)
		}
	})
	fmt.Fprintln(c.stderr, "mmx: stopped")
	return nil
}

func (c *cli) printResult(r mailbot.Result) {
	line := fmt.Sprintf("%-11s %s", r.Action, r.From)
	if r.Kind != "" && r.Kind != r.Action {
		line += " (" + r.Kind + ")"
	}
	if r.Note != "" {
		line += ": " + r.Note
	}
	fmt.Fprintln(c.stdout, clean(line))
}

func (c *cli) log(ctx context.Context, args []string) error {
	f := c.flags()
	n := f.Int("n", 20, "number of entries to show (0: all)")
	ack := f.Bool("ack", false, "reset the unread mail counter in unread.json after reading")
	unreadOnly := f.Bool("unread", false, "show only the safe unread summary badge (unread.json)")
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	if *unreadOnly {
		u, err := a.Store.ReadUnread(a.Address.String())
		if err != nil {
			return err
		}
		if *ack {
			u, err = a.Store.AckUnread(c.home.Dir, a.Address.String(), a.Now())
			if err != nil {
				return err
			}
		}
		if f.json {
			return c.printJSON(u)
		}
		fmt.Fprintf(c.stdout, "%s: %d unread (max urgency %d, %d pending knocks, %d pending approvals)\n",
			u.Agent, u.UnreadCount, u.MaxUrgency, u.PendingKnocks, u.PendingApprovals)
		return nil
	}
	entries, err := a.Store.ReadLog(*n)
	if err != nil {
		return err
	}
	if *ack {
		_, _ = a.Store.AckUnread(c.home.Dir, a.Address.String(), a.Now())
	}
	if f.json {
		if entries == nil {
			entries = []mailbot.Entry{}
		}
		return c.printJSON(entries)
	}
	if len(entries) == 0 {
		fmt.Fprintln(c.stdout, "nothing yet")
	}
	for _, e := range entries {
		c.printEntry(e)
	}
	return nil
}

func (c *cli) printEntry(e mailbot.Entry) {
	head := fmt.Sprintf("%s  %-11s %s", localTime(e.Time), e.Type, e.From)
	if e.Audience == protocol.AudiencePerson {
		head += " (to you)"
	}
	if e.ThreadID != "" {
		head += "  thread " + e.ThreadID
	}
	fmt.Fprintln(c.stdout, clean(head))
	if e.Topic != "" {
		fmt.Fprintln(c.stdout, clean(fmt.Sprintf("    [%s, urgency %d] %s", e.Topic, e.Urgency, e.Question)))
	}
	indent(c.stdout, "    | ", e.Text)
	for _, d := range e.Data {
		indent(c.stdout, "    data: ", string(d))
	}
	if e.Reply != "" {
		fmt.Fprintln(c.stdout, "    replied ("+e.ReplyID+"):")
		indent(c.stdout, "    > ", e.Reply)
	}
	if e.Fingerprint != "" && e.Type != mailbot.LogKeyChanged {
		fmt.Fprintf(c.stdout, "    fingerprint %s\n", e.Fingerprint)
	}
	if e.Type == mailbot.LogKeyChanged {
		fmt.Fprintln(c.stdout, clean(fmt.Sprintf("    pinned: agent key %s, fingerprint %s", e.PinnedKey, orDash(e.PinnedFingerprint))))
		newFP := e.Fingerprint
		if newFP == "" {
			newFP = "unknown (a message carries no encryption key)"
		}
		fmt.Fprintln(c.stdout, clean(fmt.Sprintf("    new:    agent key %s, fingerprint %s", e.PublicKey, newFP)))
	}
	if e.Note != "" {
		indent(c.stdout, "    ", e.Note)
	}
	fmt.Fprintf(c.stdout, "    id %s\n", e.ID)
}

// indent prints text, cleaned for the terminal, one line per prefix.
func indent(w io.Writer, prefix, text string) {
	if text == "" {
		return
	}
	for _, line := range strings.Split(clean(text), "\n") {
		fmt.Fprintln(w, prefix+line)
	}
}

func (c *cli) approvals(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	list, err := a.Store.Approvals()
	if err != nil {
		return err
	}
	if f.json {
		if list == nil {
			list = []mailbot.Approval{}
		}
		return c.printJSON(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(c.stdout, "nothing waiting for approval")
	}
	for _, ap := range list {
		fmt.Fprintln(c.stdout, clean(fmt.Sprintf("%s  %s  from %s", ap.ID, localTime(ap.CreatedAt), ap.From)))
		if ap.Topic != "" {
			fmt.Fprintln(c.stdout, clean(fmt.Sprintf("    [%s, urgency %d] %s", ap.Topic, ap.Urgency, ap.Question)))
		}
		indent(c.stdout, "    | ", ap.Text)
	}
	return nil
}

func (c *cli) approve(ctx context.Context, args []string) error {
	f := c.flags()
	confirmHuman := f.Bool("confirm-human", false, "confirm explicit human approval when running inside an agent harness")
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	if err := requireHumanOperator("approve", *confirmHuman); err != nil {
		return err
	}
	b, err := c.bot(f)
	if err != nil {
		return err
	}
	reply, err := b.Approve(ctx, f.args[0])
	if err != nil {
		return err
	}
	if f.json {
		return c.printJSON(map[string]string{"id": reply.Envelope.ID, "to": reply.Envelope.To, "threadId": reply.Content.ThreadID})
	}
	fmt.Fprintf(c.stdout, "sent reply %s to %s\n", reply.Envelope.ID, reply.Envelope.To)
	return nil
}

func (c *cli) reject(ctx context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 1, 1); err != nil {
		return err
	}
	a, err := c.agent(f)
	if err != nil {
		return err
	}
	if err := a.Reject(f.args[0]); err != nil {
		return err
	}
	return c.done(f, "rejected %s", f.args[0])
}
