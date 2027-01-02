// Package mailbot is the receiving side of the mailmaxxing client: the local state of each
// agent, the actions a person takes (knock, accept, send, ...), and the pipeline that turns
// inbox items into person-log entries, automatic answers and approvals (SPEC §10).
package mailbot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Bot runs the pipeline for one agent.
type Bot struct {
	Agent   *Agent
	Config  Config
	Models  *http.Client                 // for model endpoints; nil uses a plain client (timeouts come from Config)
	Stderr  io.Writer                    // the escalate command's stderr; nil is os.Stderr
	OnEntry func(Entry, UnreadSummary)   // optional local callback fired when an entry is appended (e.g. MCP live push)
}

// Result says what the pipeline did with one inbox item.
type Result struct {
	Item   string `json:"item"`
	From   string `json:"from"`
	ID     string `json:"id,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Action string `json:"action"` // a log entry type, or ActionDuplicate
	Note   string `json:"note,omitempty"`
}

// ActionDuplicate marks an item whose envelope was already handled.
const ActionDuplicate = "duplicate"

const (
	inboxBatch = 50
	serveWait  = 25
	maxBackoff = time.Minute
)

func (b *Bot) models() *http.Client {
	if b.Models != nil {
		return b.Models
	}
	return &http.Client{}
}

// Sync pulls one inbox page, waiting up to wait seconds, handles each item and then
// acknowledges the items whose outcome is saved locally.
func (b *Bot) Sync(ctx context.Context, wait int) ([]Result, error) {
	a := b.Agent
	items, err := a.API.Inbox(ctx, a.Address.Name, wait, inboxBatch)
	if err != nil {
		return nil, err
	}
	var (
		results []Result
		done    []string
		failed  error
	)
	for _, item := range items {
		r, err := b.Handle(ctx, item)
		if err != nil {
			failed = fmt.Errorf("inbox item %s: %w", item.ID, err)
			break
		}
		results = append(results, r)
		done = append(done, item.ID)
	}
	if len(done) > 0 {
		// Handled items are acknowledged even when interrupted: their outcome is saved.
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if _, err := a.API.Ack(actx, a.Address.Name, done); err != nil && failed == nil {
			failed = fmt.Errorf("ack: %w", err)
		}
	}
	return results, failed
}

// Serve long-polls the inbox until ctx is done, backing off on errors. report sees every
// handled item and every error.
func (b *Bot) Serve(ctx context.Context, report func(Result, error)) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		results, err := b.Sync(ctx, serveWait)
		for _, r := range results {
			report(r, nil)
		}
		if ctx.Err() != nil {
			return
		}
		delay := time.Duration(0)
		if err != nil {
			report(Result{}, err)
			delay = backoff
			var apiErr *client.Error
			if errors.As(err, &apiErr) && apiErr.RetryAfter > delay {
				delay = apiErr.RetryAfter
			}
			backoff = min(backoff*2, maxBackoff)
		} else {
			backoff = time.Second
			if len(results) == 0 && time.Since(start) < time.Second {
				// The server answered an empty long-poll at once; do not spin.
				delay = time.Second
			}
		}
		if delay > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(delay):
			}
		}
	}
}

// open verifies the item with the key it came with and checks it is addressed to us.
func (a *Agent) open(item protocol.InboxItem, now time.Time) (protocol.Envelope, error) {
	key, err := protocol.DecodePublicKey(item.From.PublicKey)
	if err != nil {
		return protocol.Envelope{}, err
	}
	env, err := item.Wire().Open(key, now)
	if err != nil {
		return protocol.Envelope{}, err
	}
	if env.From != item.From.Address {
		return protocol.Envelope{}, fmt.Errorf("envelope is from %s but the server says %s", env.From, item.From.Address)
	}
	if env.To != a.Address.String() {
		return protocol.Envelope{}, fmt.Errorf("envelope is addressed to %s", env.To)
	}
	return env, nil
}

// delivery is a verified inbox item. A message also has its decrypted content, or the
// reason it has none.
type delivery struct {
	key     string // the agent key the envelope verified with
	env     protocol.Envelope
	content protocol.Content
	invalid error
}

// job is a message whose route the models decide, within max.
type job struct {
	d       delivery
	contact Contact
	max     string
	entry   Entry
}

// Handle runs one inbox item through the pipeline. It returns an error only when the
// outcome could not be saved (or ctx ended); the item must then not be acknowledged.
func (b *Bot) Handle(ctx context.Context, item protocol.InboxItem) (Result, error) {
	return b.handle(ctx, item, false)
}

// handle is Handle; replay runs a held item again after trust, although it was seen.
func (b *Bot) handle(ctx context.Context, item protocol.InboxItem, replay bool) (Result, error) {
	a := b.Agent
	now := a.now()
	res := Result{Item: item.ID, From: item.From.Address}
	env, err := a.open(item, now)
	if err != nil {
		res.Action, res.Note = LogInvalid, err.Error()
		return res, a.Store.AppendLog(Entry{Time: now, Type: LogInvalid, From: item.From.Address, Note: err.Error()})
	}
	res.ID, res.Kind = env.ID, env.Kind
	d := delivery{key: item.From.PublicKey, env: env}
	if env.Kind == protocol.KindMessage {
		d.content, d.invalid = env.Decrypt(a.EncKey)
	}

	var (
		pending    *job
		logged     *Entry
		unread     UnreadSummary
		actionable bool
	)
	err = a.Store.Update(now, func(s *State) error {
		if !replay && s.Seen.Has(env.From, env.ID) {
			res.Action = ActionDuplicate
			return nil
		}
		entry, j := b.decide(s, d, now)
		if j != nil {
			pending = j
			return nil
		}
		if entry.Type == LogKeyChanged {
			if err := a.Store.SaveHeld(env.From, Held{EnvelopeID: env.ID, Item: item}); err != nil {
				return err
			}
		}
		if err := a.Store.AppendLog(entry); err != nil {
			return err
		}
		s.Seen.Add(env.From, env.ID, env.ExpiresAt)
		res.Action, res.Note = entry.Type, entry.Note
		aps, _ := a.Store.Approvals()
		unread, actionable, _ = a.Store.RecordUnread(b.Config.HomeDir(), a.Address.String(), entry, len(s.Requests), len(aps), now)
		logged = &entry
		return nil
	})
	if err != nil || pending == nil {
		if err == nil && logged != nil {
			if actionable {
				b.fireNotify(ctx, *logged, unread)
			}
			if b.OnEntry != nil {
				b.OnEntry(*logged, unread)
			}
		}
		return res, err
	}

	entry, reply, err := b.route(ctx, pending)
	if err != nil {
		return res, err
	}
	now2 := a.now()
	err = a.Store.Update(now2, func(s *State) error {
		if err := a.Store.AppendLog(entry); err != nil {
			return err
		}
		s.Seen.Add(env.From, env.ID, env.ExpiresAt)
		if reply != nil {
			s.Seen.AddAutoReply(reply.Envelope.ID, reply.Envelope.ExpiresAt)
		}
		aps, _ := a.Store.Approvals()
		unread, actionable, _ = a.Store.RecordUnread(b.Config.HomeDir(), a.Address.String(), entry, len(s.Requests), len(aps), now2)
		return nil
	})
	if err == nil {
		if actionable {
			b.fireNotify(ctx, entry, unread)
		}
		if b.OnEntry != nil {
			b.OnEntry(entry, unread)
		}
	}
	res.Action, res.Note = entry.Type, entry.Note
	return res, err
}

// keyChanged reports whether d came with keys other than the ones pinned for the contact.
// Only knocks and accepts carry an encryption key.
func keyChanged(c Contact, d delivery) bool {
	if c.PublicKey == "" {
		return false
	}
	return c.PublicKey != d.key || (c.EncKey != "" && d.env.EncKey != "" && c.EncKey != d.env.EncKey)
}

// decide handles everything that needs no model, under the state lock. It returns either
// the finished log entry, or a job for the models.
func (b *Bot) decide(s *State, d delivery, now time.Time) (Entry, *job) {
	env, msg := d.env, d.content
	e := Entry{Time: now, From: env.From, ID: env.ID}
	contact, isContact := s.Contacts[env.From]

	if isContact && keyChanged(contact, d) {
		// A held message brings no encryption key: keep one a held knock or accept brought
		// with the same agent key.
		if env.EncKey != "" || contact.PendingKey != d.key {
			contact.PendingEncKey = env.EncKey
		}
		contact.PendingKey = d.key
		s.Contacts[env.From] = contact
		e.Type, e.PublicKey, e.PinnedKey = LogKeyChanged, d.key, contact.PublicKey
		e.Fingerprint, e.PinnedFingerprint = fingerprint(env.From, d.key, env.EncKey), contact.Fingerprint(env.From)
		if env.Kind == protocol.KindMessage {
			// Whoever holds the unpinned key wrote this; the person sees it only after trust.
			e.Note = "held: signed by an unpinned key; content not shown until you run mmx trust " + env.From
		} else {
			e.Note = fmt.Sprintf("held: %s came with other keys than the ones pinned; check the change with the sender and, if it is expected, run: mmx trust %s", env.Kind, env.From)
		}
		return e, nil
	}
	if env.Kind == protocol.KindMessage && d.invalid == nil {
		e.ThreadID, e.InReplyTo, e.Audience = msg.ThreadID, msg.InReplyTo, msg.Audience
		e.Text, e.Data = msg.Text(), dataParts(msg)
	}

	switch env.Kind {
	case protocol.KindKnock:
		if contact.Blocked {
			e.Type, e.Note = LogUnexpected, "knock from a blocked address; dropped"
			return e, nil
		}
		req := Request{ID: env.ID, PublicKey: d.key, EncKey: env.EncKey, ReceivedAt: now}
		noteHint := "accept with: mmx accept " + env.From
		if env.Note != "" {
			if intro, err := env.DecryptKnockNote(b.Agent.EncKey); err == nil && intro != "" {
				req.Intro = intro
				e.Text = intro
			} else {
				noteHint += " (encrypted intro note could not be decrypted)"
			}
		}
		s.Requests[env.From] = req
		e.Type, e.PublicKey, e.Fingerprint = LogKnock, d.key, req.Fingerprint(env.From)
		e.Note = noteHint
		return e, nil

	case protocol.KindAccept:
		if _, knocked := s.Knocks[env.From]; !knocked {
			e.Type, e.Note = LogUnexpected, "accept without a knock from this agent; ignored"
			return e, nil
		}
		delete(s.Knocks, env.From)
		route := b.Config.DefaultRoute
		if isContact && contact.Active() {
			route = contact.Route
		}
		c := Contact{PublicKey: d.key, EncKey: env.EncKey, Route: route, RawToModel: contact.RawToModel, PinnedAt: now}
		s.Contacts[env.From] = c
		e.Type, e.PublicKey, e.Fingerprint = LogAccepted, d.key, c.Fingerprint(env.From)
		e.Note = "contact added with route " + route
		return e, nil
	}

	switch {
	case d.invalid != nil:
		e.Type, e.Note = LogInvalid, "content: "+d.invalid.Error()
	case !isContact || !contact.Active():
		e.Type, e.Note = LogUnexpected, "message from an address that is not a contact; dropped"
	case msg.Audience == protocol.AudiencePerson:
		e.Type, e.Note = LogNotify, "audience person"
	case contact.Route == RouteNotify:
		e.Type = LogNotify
	case msg.InReplyTo != "" && s.Seen.IsAutoReply(msg.InReplyTo):
		e.Type, e.Note = LogNotify, "reply to an automatic answer; not handled automatically again"
	case e.Text == "":
		e.Type, e.Note = LogNotify, "no text parts for the models"
	default:
		return e, &job{d: d, contact: contact, max: contact.Route, entry: e}
	}
	return e, nil
}

// route lets the receptionist lower the contact's route and carries the result out. Model
// and delivery failures end at notify; only a cancelled ctx is an error.
func (b *Bot) route(ctx context.Context, j *job) (Entry, *Sent, error) {
	e := j.entry
	notify := func(note string) (Entry, *Sent, error) {
		if ctx.Err() != nil {
			return e, nil, ctx.Err()
		}
		e.Type, e.Note = LogNotify, note
		return e, nil, nil
	}
	env, msg := j.d.env, j.d.content

	route := j.max
	var triage *Triage
	if r := b.Config.Receptionist; r != nil {
		t, err := classify(ctx, b.models(), r, b.Config.UserProfile, env.From, msg.Text())
		if err != nil {
			return notify("receptionist failed: " + err.Error())
		}
		triage = &t
		e.Topic, e.Urgency, e.Question = t.Topic, t.Urgency, t.Question
		if t.Route == RouteEscalate && j.max == RouteAnswer {
			// Action/commitment/credential demands from an answer-only contact must not
			// invoke the answer LLM or auto-reply; drop straight to notify.
			return notify("action request from answer-only contact; not auto-answered")
		}
		route = minRoute(t.Route, j.max)
	}

	switch route {
	case RouteAnswer:
		reply, err := b.answer(ctx, j, triage)
		if err != nil {
			return notify("not answered: " + err.Error())
		}
		e.Type, e.Reply, e.ReplyID = LogAnswered, reply.Content.Text(), reply.Envelope.ID
		return e, &reply, nil
	case RouteEscalate:
		if b.Config.Escalate == nil {
			return notify("escalate route, but mailbot.json has no escalate.command")
		}
		ap := Approval{
			ID: protocol.NewUUID(), CreatedAt: b.Agent.now(), From: env.From, ThreadID: msg.ThreadID,
			MessageID: env.ID, Text: msg.Text(),
		}
		if triage != nil {
			ap.Topic, ap.Urgency, ap.Question = triage.Topic, triage.Urgency, triage.Question
		}
		if err := b.Agent.Store.SaveApproval(ap); err != nil {
			return e, nil, err
		}
		e.Type, e.Approval = LogEscalated, ap.ID
		e.Note = "approve with: mmx approve " + ap.ID
		return e, nil, nil
	default:
		e.Type = LogNotify
		if triage != nil {
			e.Note = "receptionist chose notify"
		}
		return e, nil, nil
	}
}

// answer asks the answer model and sends its reply, encrypted, in the same thread.
func (b *Bot) answer(ctx context.Context, j *job, t *Triage) (Sent, error) {
	cfg := b.Config.Answer
	if cfg == nil {
		return Sent{}, errors.New("mailbot.json has no answer model")
	}
	if t == nil && !j.contact.RawToModel {
		return Sent{}, errors.New("no receptionist summary, and the contact's text may not go to the model (route --raw)")
	}
	env, msg := j.d.env, j.d.content
	msgs, err := answerPrompt(cfg, b.Config.UserProfile, env.From, t, msg.Text(), j.contact.RawToModel)
	if err != nil {
		return Sent{}, err
	}
	text, err := chat(ctx, b.models(), &cfg.ModelConfig, msgs, map[string]any{"max_tokens": cfg.MaxTokens})
	if err != nil {
		return Sent{}, fmt.Errorf("answer model: %w", err)
	}
	if text == "" {
		return Sent{}, errors.New("answer model returned nothing")
	}
	reply, err := b.Agent.Send(ctx, env.From, text, SendOptions{
		ThreadID: msg.ThreadID, InReplyTo: env.ID, Role: protocol.RoleAgent,
	})
	if err != nil {
		return Sent{}, fmt.Errorf("sending the answer: %w", err)
	}
	return reply, nil
}

func dataParts(c protocol.Content) []json.RawMessage {
	if c.Message == nil {
		return nil
	}
	var out []json.RawMessage
	for _, p := range c.Message.Parts {
		if p.Data != nil {
			out = append(out, p.Data)
		}
	}
	return out
}

// escalateInput is what the escalate command reads on stdin.
type escalateInput struct {
	From      string `json:"from"`
	ThreadID  string `json:"threadId"`
	MessageID string `json:"messageId"`
	Topic     string `json:"topic"`
	Question  string `json:"question"`
	Text      string `json:"text"`
}

type escalateJSONOutput struct {
	Reply   string `json:"reply"`
	NoReply bool   `json:"noReply"`
}

func resolveEscalateReply(mode, fileText, stdoutText string, fileWritten bool, stderr io.Writer, cmdName string) (reply string, sendReply bool, err error) {
	switch mode {
	case ReplyModeNone:
		if stdoutText != "" && stderr != nil {
			fmt.Fprintln(stderr, stdoutText)
		}
		return "", false, nil
	case ReplyModeFile:
		if stdoutText != "" && stderr != nil {
			fmt.Fprintln(stderr, stdoutText)
		}
		if !fileWritten || fileText == "" {
			return "", false, fmt.Errorf("escalate command %q (replyMode=file) wrote nothing to $MMX_REPLY_FILE; no reply sent", cmdName)
		}
		return fileText, true, nil
	case ReplyModeJSON:
		var parsed escalateJSONOutput
		if jerr := json.Unmarshal([]byte(stdoutText), &parsed); jerr != nil {
			return "", false, fmt.Errorf("escalate command %q (replyMode=json) did not write valid JSON {\"reply\":\"...\"}: %w", cmdName, jerr)
		}
		if parsed.NoReply || strings.TrimSpace(parsed.Reply) == "" {
			return "", false, nil
		}
		return strings.TrimSpace(parsed.Reply), true, nil
	default: // "" or ReplyModeAuto
		if fileWritten && fileText != "" {
			if stdoutText != "" && stderr != nil {
				fmt.Fprintln(stderr, stdoutText)
			}
			return fileText, true, nil
		}
		if strings.HasPrefix(stdoutText, "{") && strings.HasSuffix(stdoutText, "}") {
			var parsed escalateJSONOutput
			dec := json.NewDecoder(strings.NewReader(stdoutText))
			dec.DisallowUnknownFields()
			if dec.Decode(&parsed) == nil && !dec.More() {
				if parsed.NoReply || strings.TrimSpace(parsed.Reply) == "" {
					return "", false, nil
				}
				return strings.TrimSpace(parsed.Reply), true, nil
			}
		}
		if stdoutText == "" {
			return "", false, fmt.Errorf("escalate command %q printed nothing; no reply sent", cmdName)
		}
		if HasCrashTrace(stdoutText) {
			return "", false, fmt.Errorf("escalate command %q emitted a runtime crash trace on stdout; refusing to email it to %s", cmdName, "sender")
		}
		if hits := ScanSensitiveText(stdoutText); len(hits) > 0 {
			return "", false, fmt.Errorf("escalate command %q emitted sensitive material (%v) on stdout; write explicit replies to $MMX_REPLY_FILE instead", cmdName, hits)
		}
		return stdoutText, true, nil
	}
}

// Approve runs escalate.command for an approval and sends its output, encrypted, as the
// reply (unless replyMode=none or JSON {"noReply":true} suppresses the outgoing message).
func (b *Bot) Approve(ctx context.Context, id string) (Sent, error) {
	a := b.Agent
	ap, err := a.Store.FindApproval(id)
	if err != nil {
		return Sent{}, err
	}
	if b.Config.Escalate == nil {
		return Sent{}, errors.New("mailbot.json has no escalate.command")
	}
	input, err := json.Marshal(escalateInput{
		From: ap.From, ThreadID: ap.ThreadID, MessageID: ap.MessageID, Topic: ap.Topic, Question: ap.Question, Text: ap.Text,
	})
	if err != nil {
		return Sent{}, err
	}
	replyTmp, err := os.CreateTemp("", "mmx-reply-*.txt")
	if err != nil {
		return Sent{}, err
	}
	replyPath := replyTmp.Name()
	_ = replyTmp.Chmod(0o600)
	_ = replyTmp.Close()
	defer os.Remove(replyPath)

	argv := b.Config.Escalate.Command
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var out bytes.Buffer
	stderr := b.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(input), &out, stderr
	cmd.Env = append(os.Environ(),
		"MMX_REPLY_FILE="+replyPath,
		"MMX_APPROVAL_ID="+ap.ID,
		"MMX_FROM="+ap.From,
		"MMX_THREAD_ID="+ap.ThreadID,
		"MMX_TOPIC="+ap.Topic,
	)
	if err := cmd.Run(); err != nil {
		return Sent{}, fmt.Errorf("escalate command %q: %w", argv[0], err)
	}
	rawReplyFile, fileErr := os.ReadFile(replyPath)
	fileText := strings.TrimSpace(string(rawReplyFile))
	fileWritten := fileErr == nil && len(rawReplyFile) > 0

	text, sendReply, err := resolveEscalateReply(b.Config.Escalate.ReplyMode, fileText, strings.TrimSpace(out.String()), fileWritten, stderr, argv[0])
	if err != nil {
		return Sent{}, err
	}
	if !sendReply {
		err = a.Store.AppendLog(Entry{
			Time: a.now(), Type: LogApproved, From: ap.From, ID: ap.MessageID, ThreadID: ap.ThreadID,
			Approval: ap.ID, Note: "approved (no reply sent)",
		})
		if err != nil {
			return Sent{}, err
		}
		return Sent{}, a.Store.DeleteApproval(ap.ID)
	}
	reply, err := a.Send(ctx, ap.From, text, SendOptions{ThreadID: ap.ThreadID, InReplyTo: ap.MessageID, Role: protocol.RoleAgent})
	if err != nil {
		return Sent{}, err
	}
	err = a.Store.AppendLog(Entry{
		Time: a.now(), Type: LogApproved, From: ap.From, ID: ap.MessageID, ThreadID: ap.ThreadID,
		Reply: text, ReplyID: reply.Envelope.ID, Approval: ap.ID,
	})
	if err != nil {
		return reply, err
	}
	return reply, a.Store.DeleteApproval(ap.ID)
}

// Trust pins the new keys a contact's held mail came with (SPEC §10.3), after the person
// confirmed the change, then runs the held items through the pipeline again, oldest first,
// and returns the updated contact and what happened to them. A change seen only on a
// message brings no encryption key, so the pinned one stays. Items that still do not match
// the pinned keys are held again.
func (b *Bot) Trust(ctx context.Context, address string) (Contact, []Result, error) {
	a := b.Agent
	addr, err := parsePeer(a, address)
	if err != nil {
		return Contact{}, nil, err
	}
	from := addr.String()
	held, err := a.Store.HeldFrom(from)
	if err != nil {
		return Contact{}, nil, err
	}
	var c Contact
	err = a.Store.Update(a.now(), func(s *State) error {
		c = s.Contacts[from]
		switch {
		case c.PendingKey != "":
			c.PublicKey = c.PendingKey
			if c.PendingEncKey != "" {
				c.EncKey = c.PendingEncKey
			}
			c.PendingKey, c.PendingEncKey, c.PinnedAt = "", "", a.now()
			s.Contacts[from] = c
		case len(held) == 0:
			return fmt.Errorf("no held key change for %s", addr)
		}
		// Without a pending key, an earlier trust was interrupted: finish its replay.
		return nil
	})
	if err != nil {
		return c, nil, err
	}
	var results []Result
	for _, h := range held {
		r, err := b.handle(ctx, h.Item, true)
		if err != nil {
			return c, results, err
		}
		results = append(results, r)
		if r.Action != LogKeyChanged {
			if err := a.Store.DeleteHeld(from, h.EnvelopeID); err != nil {
				return c, results, err
			}
		}
	}
	return c, results, nil
}

// Reject drops an approval without running anything.
func (a *Agent) Reject(id string) error {
	ap, err := a.Store.FindApproval(id)
	if err != nil {
		return err
	}
	if err := a.Store.DeleteApproval(ap.ID); err != nil {
		return err
	}
	return a.Store.AppendLog(Entry{Time: a.now(), Type: LogRejected, From: ap.From, ID: ap.MessageID, ThreadID: ap.ThreadID, Approval: ap.ID})
}
