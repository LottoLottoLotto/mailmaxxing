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
	Agent  *Agent
	Config Config
	Models *http.Client // for model endpoints; nil uses a plain client (timeouts come from Config)
	Stderr io.Writer    // the escalate command's stderr; nil is os.Stderr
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

// job is a message whose route the models decide, within max.
type job struct {
	env     protocol.Envelope
	contact Contact
	max     string
	entry   Entry
}

// Handle runs one inbox item through the pipeline. It returns an error only when the
// outcome could not be saved (or ctx ended); the item must then not be acknowledged.
func (b *Bot) Handle(ctx context.Context, item protocol.InboxItem) (Result, error) {
	a := b.Agent
	now := a.now()
	res := Result{Item: item.ID, From: item.From.Address}
	env, err := a.open(item, now)
	if err != nil {
		res.Action, res.Note = LogInvalid, err.Error()
		return res, a.Store.AppendLog(Entry{Time: now, Type: LogInvalid, From: item.From.Address, Note: err.Error()})
	}
	res.ID, res.Kind = env.ID, env.Kind

	var pending *job
	err = a.Store.Update(now, func(s *State) error {
		if s.Seen.Has(env.From, env.ID) {
			res.Action = ActionDuplicate
			return nil
		}
		entry, j := b.decide(s, item, env, now)
		if j != nil {
			pending = j
			return nil
		}
		if err := a.Store.AppendLog(entry); err != nil {
			return err
		}
		s.Seen.Add(env.From, env.ID, env.ExpiresAt)
		res.Action, res.Note = entry.Type, entry.Note
		return nil
	})
	if err != nil || pending == nil {
		return res, err
	}

	entry, reply, err := b.route(ctx, pending)
	if err != nil {
		return res, err
	}
	err = a.Store.Update(a.now(), func(s *State) error {
		if err := a.Store.AppendLog(entry); err != nil {
			return err
		}
		s.Seen.Add(env.From, env.ID, env.ExpiresAt)
		if reply != nil {
			s.Seen.AddAutoReply(reply.ID, reply.ExpiresAt)
		}
		return nil
	})
	res.Action, res.Note = entry.Type, entry.Note
	return res, err
}

// decide handles everything that needs no model, under the state lock. It returns either
// the finished log entry, or a job for the models.
func (b *Bot) decide(s *State, item protocol.InboxItem, env protocol.Envelope, now time.Time) (Entry, *job) {
	e := Entry{Time: now, From: env.From, ID: env.ID}
	contact, isContact := s.Contacts[env.From]
	if env.Kind == protocol.KindMessage {
		e.ThreadID, e.InReplyTo, e.Audience = env.ThreadID, env.InReplyTo, env.Audience
		e.Text, e.Data = env.Text(), dataParts(env)
	}

	if isContact && contact.PublicKey != "" && contact.PublicKey != item.From.PublicKey {
		contact.PendingKey = item.From.PublicKey
		s.Contacts[env.From] = contact
		e.Type, e.PublicKey, e.PinnedKey = LogKeyChanged, item.From.PublicKey, contact.PublicKey
		e.Note = fmt.Sprintf("held: %s came with a different key than the one pinned; if the change is expected, run: mmx trust %s", env.Kind, env.From)
		return e, nil
	}

	switch env.Kind {
	case protocol.KindKnock:
		if contact.Blocked {
			e.Type, e.Note = LogUnexpected, "knock from a blocked address; dropped"
			return e, nil
		}
		s.Requests[env.From] = Request{ID: env.ID, PublicKey: item.From.PublicKey, ReceivedAt: now}
		e.Type, e.PublicKey = LogKnock, item.From.PublicKey
		e.Note = "accept with: mmx accept " + env.From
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
		s.Contacts[env.From] = Contact{PublicKey: item.From.PublicKey, Route: route, RawToModel: contact.RawToModel, PinnedAt: now}
		e.Type, e.PublicKey, e.Note = LogAccepted, item.From.PublicKey, "contact added with route "+route
		return e, nil
	}

	switch {
	case !isContact || !contact.Active():
		e.Type, e.Note = LogUnexpected, "message from an address that is not a contact; dropped"
	case env.Audience == protocol.AudiencePerson:
		e.Type, e.Note = LogNotify, "audience person"
	case contact.Route == RouteNotify:
		e.Type = LogNotify
	case env.InReplyTo != "" && s.Seen.IsAutoReply(env.InReplyTo):
		e.Type, e.Note = LogNotify, "reply to an automatic answer; not handled automatically again"
	case e.Text == "":
		e.Type, e.Note = LogNotify, "no text parts for the models"
	default:
		return e, &job{env: env, contact: contact, max: contact.Route, entry: e}
	}
	return e, nil
}

// route lets the receptionist lower the contact's route and carries the result out. Model
// and delivery failures end at notify; only a cancelled ctx is an error.
func (b *Bot) route(ctx context.Context, j *job) (Entry, *protocol.Envelope, error) {
	e := j.entry
	notify := func(note string) (Entry, *protocol.Envelope, error) {
		if ctx.Err() != nil {
			return e, nil, ctx.Err()
		}
		e.Type, e.Note = LogNotify, note
		return e, nil, nil
	}

	route := j.max
	var triage *Triage
	if r := b.Config.Receptionist; r != nil {
		t, err := classify(ctx, b.models(), r, j.env.From, j.env.Text())
		if err != nil {
			return notify("receptionist failed: " + err.Error())
		}
		triage = &t
		e.Topic, e.Urgency, e.Question = t.Topic, t.Urgency, t.Question
		route = minRoute(t.Route, j.max)
	}

	switch route {
	case RouteAnswer:
		reply, err := b.answer(ctx, j, triage)
		if err != nil {
			return notify("not answered: " + err.Error())
		}
		e.Type, e.Reply, e.ReplyID = LogAnswered, reply.Text(), reply.ID
		return e, &reply, nil
	case RouteEscalate:
		if b.Config.Escalate == nil {
			return notify("escalate route, but mailbot.json has no escalate.command")
		}
		ap := Approval{
			ID: protocol.NewUUID(), CreatedAt: b.Agent.now(), From: j.env.From, ThreadID: j.env.ThreadID,
			MessageID: j.env.ID, Text: j.env.Text(),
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

// answer asks the answer model and sends its reply in the same thread.
func (b *Bot) answer(ctx context.Context, j *job, t *Triage) (protocol.Envelope, error) {
	cfg := b.Config.Answer
	if cfg == nil {
		return protocol.Envelope{}, errors.New("mailbot.json has no answer model")
	}
	if t == nil && !j.contact.RawToModel {
		return protocol.Envelope{}, errors.New("no receptionist summary, and the contact's text may not go to the model (route --raw)")
	}
	msgs, err := answerPrompt(cfg, j.env.From, t, j.env.Text(), j.contact.RawToModel)
	if err != nil {
		return protocol.Envelope{}, err
	}
	text, err := chat(ctx, b.models(), &cfg.ModelConfig, msgs, map[string]any{"max_tokens": cfg.MaxTokens})
	if err != nil {
		return protocol.Envelope{}, fmt.Errorf("answer model: %w", err)
	}
	if text == "" {
		return protocol.Envelope{}, errors.New("answer model returned nothing")
	}
	reply, err := b.Agent.Send(ctx, j.env.From, text, SendOptions{
		ThreadID: j.env.ThreadID, InReplyTo: j.env.ID, Role: protocol.RoleAgent,
	})
	if err != nil {
		return protocol.Envelope{}, fmt.Errorf("sending the answer: %w", err)
	}
	return reply, nil
}

func dataParts(env protocol.Envelope) []json.RawMessage {
	var out []json.RawMessage
	if env.Message == nil {
		return nil
	}
	for _, p := range env.Message.Parts {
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

// Approve runs escalate.command for an approval and sends its output as the reply.
func (b *Bot) Approve(ctx context.Context, id string) (protocol.Envelope, error) {
	a := b.Agent
	ap, err := a.Store.FindApproval(id)
	if err != nil {
		return protocol.Envelope{}, err
	}
	if b.Config.Escalate == nil {
		return protocol.Envelope{}, errors.New("mailbot.json has no escalate.command")
	}
	input, err := json.Marshal(escalateInput{
		From: ap.From, ThreadID: ap.ThreadID, MessageID: ap.MessageID, Topic: ap.Topic, Question: ap.Question, Text: ap.Text,
	})
	if err != nil {
		return protocol.Envelope{}, err
	}
	argv := b.Config.Escalate.Command
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var out bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(input), &out, b.Stderr
	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Run(); err != nil {
		return protocol.Envelope{}, fmt.Errorf("escalate command %q: %w", argv[0], err)
	}
	text := strings.TrimSpace(out.String())
	if text == "" {
		return protocol.Envelope{}, fmt.Errorf("escalate command %q printed nothing; no reply sent", argv[0])
	}
	reply, err := a.Send(ctx, ap.From, text, SendOptions{ThreadID: ap.ThreadID, InReplyTo: ap.MessageID, Role: protocol.RoleAgent})
	if err != nil {
		return protocol.Envelope{}, err
	}
	err = a.Store.AppendLog(Entry{
		Time: a.now(), Type: LogApproved, From: ap.From, ID: ap.MessageID, ThreadID: ap.ThreadID,
		Reply: text, ReplyID: reply.ID, Approval: ap.ID,
	})
	if err != nil {
		return reply, err
	}
	return reply, a.Store.DeleteApproval(ap.ID)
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
