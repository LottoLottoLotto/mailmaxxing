package mailbot

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Agent is one local agent: its key, its home server and its state directory.
type Agent struct {
	Address  protocol.Address
	Key      ed25519.PrivateKey
	API      *client.Client
	Store    Store
	HTTP     *http.Client    // for discovery and directory lookups of other domains
	Insecure client.Insecure // domains discovered over plain HTTP
	Now      func() time.Time
}

// envelopeLifetime is how long sent envelopes stay deliverable: the most SPEC §5.2 allows,
// so a recipient that is offline for days still gets them.
const envelopeLifetime = protocol.MaxLifetime

func (a *Agent) now() time.Time { return a.Now().UTC() }

// send seals env with the agent's key and posts it to the outbox.
func (a *Agent) send(ctx context.Context, env protocol.Envelope) (protocol.Envelope, error) {
	now := a.now()
	env.ID = protocol.NewUUID()
	env.From = a.Address.String()
	env.CreatedAt = now
	env.ExpiresAt = now.Add(envelopeLifetime)
	w, err := protocol.Seal(env, a.Key)
	if err != nil {
		return env, err
	}
	if _, err := a.API.Send(ctx, a.Address.Name, w); err != nil {
		return env, err
	}
	return env, nil
}

func parsePeer(a *Agent, address string) (protocol.Address, error) {
	addr, err := protocol.ParseAddress(address)
	if err != nil {
		return addr, err
	}
	if addr == a.Address {
		return addr, errors.New("that is this agent's own address")
	}
	return addr, nil
}

// Knock asks address to become a contact (SPEC §6.1) and remembers the knock, so the
// pipeline accepts only an accept that answers it. It checks the address exists first,
// because the recipient's server silently drops mail for unknown agents.
func (a *Agent) Knock(ctx context.Context, address string) (string, error) {
	to, err := parsePeer(a, address)
	if err != nil {
		return "", err
	}
	if _, err := client.Lookup(ctx, a.HTTP, to, a.Insecure); err != nil {
		if client.IsStatus(err, http.StatusNotFound) {
			return "", fmt.Errorf("%s does not exist", to)
		}
		return "", fmt.Errorf("looking up %s: %w", to, err)
	}
	env, err := a.send(ctx, protocol.Envelope{Kind: protocol.KindKnock, To: to.String()})
	if err != nil {
		return "", err
	}
	err = a.Store.Update(a.now(), func(s *State) error {
		s.Knocks[to.String()] = SentKnock{ID: env.ID, SentAt: env.CreatedAt}
		return nil
	})
	return env.ID, err
}

// Accept answers a pending knock (SPEC §6.2), pins the key the knock came with and makes
// the sender a contact with the given route.
func (a *Agent) Accept(ctx context.Context, address, route string) error {
	from, err := parsePeer(a, address)
	if err != nil {
		return err
	}
	if !ValidRoute(route) {
		return fmt.Errorf("route must be notify, answer or escalate, not %q", route)
	}
	st, err := a.Store.Load()
	if err != nil {
		return err
	}
	req, ok := st.Requests[from.String()]
	if !ok {
		return fmt.Errorf("no pending knock from %s (run mmx sync to fetch new ones)", from)
	}
	if _, err := a.send(ctx, protocol.Envelope{Kind: protocol.KindAccept, To: from.String()}); err != nil {
		return err
	}
	return a.Store.Update(a.now(), func(s *State) error {
		s.Contacts[from.String()] = Contact{PublicKey: req.PublicKey, Route: route, PinnedAt: a.now()}
		delete(s.Requests, from.String())
		return nil
	})
}

// Decline drops a pending knock (SPEC §6.3) and, with block, blocks the sender.
func (a *Agent) Decline(ctx context.Context, address string, block bool) error {
	from, err := parsePeer(a, address)
	if err != nil {
		return err
	}
	if block {
		return a.Block(ctx, from.String())
	}
	return a.Store.Update(a.now(), func(s *State) error {
		if _, ok := s.Requests[from.String()]; !ok {
			return fmt.Errorf("no pending knock from %s", from)
		}
		delete(s.Requests, from.String())
		return nil
	})
}

// Block blocks address at the server and locally, dropping any pending knock from it.
func (a *Agent) Block(ctx context.Context, address string) error {
	addr, err := parsePeer(a, address)
	if err != nil {
		return err
	}
	if _, err := a.API.SetContact(ctx, a.Address.Name, addr.String(), protocol.ContactBlocked); err != nil {
		return err
	}
	return a.Store.Update(a.now(), func(s *State) error {
		c := s.Contacts[addr.String()]
		c.Blocked = true
		s.Contacts[addr.String()] = c
		delete(s.Requests, addr.String())
		return nil
	})
}

// Unblock removes a block at the server and forgets the address locally; to talk again,
// one side knocks.
func (a *Agent) Unblock(ctx context.Context, address string) error {
	addr, err := parsePeer(a, address)
	if err != nil {
		return err
	}
	list, err := a.API.Contacts(ctx, a.Address.Name)
	if err != nil {
		return err
	}
	blocked := false
	for _, c := range list.Contacts {
		blocked = blocked || c.Address == addr.String() && c.State == protocol.ContactBlocked
	}
	if !blocked {
		return fmt.Errorf("%s is not blocked", addr)
	}
	if err := a.API.DeleteContact(ctx, a.Address.Name, addr.String()); err != nil {
		return err
	}
	return a.Store.Update(a.now(), func(s *State) error {
		delete(s.Contacts, addr.String())
		return nil
	})
}

// SetRoute sets how mail from a contact is handled; raw lets the answer model see the
// message text instead of only the receptionist's summary.
func (a *Agent) SetRoute(address, route string, raw bool) error {
	addr, err := parsePeer(a, address)
	if err != nil {
		return err
	}
	if !ValidRoute(route) {
		return fmt.Errorf("route must be notify, answer or escalate, not %q", route)
	}
	return a.Store.Update(a.now(), func(s *State) error {
		c, ok := s.Contacts[addr.String()]
		if !ok || !c.Active() {
			return fmt.Errorf("%s is not a contact", addr)
		}
		c.Route, c.RawToModel = route, raw
		s.Contacts[addr.String()] = c
		return nil
	})
}

// Trust pins the new key a contact's held mail came with (SPEC §10.3), after the person
// confirmed the change.
func (a *Agent) Trust(address string) (string, error) {
	addr, err := parsePeer(a, address)
	if err != nil {
		return "", err
	}
	var key string
	err = a.Store.Update(a.now(), func(s *State) error {
		c, ok := s.Contacts[addr.String()]
		if !ok || c.PendingKey == "" {
			return fmt.Errorf("no held key change for %s", addr)
		}
		key = c.PendingKey
		c.PublicKey, c.PendingKey, c.PinnedAt = c.PendingKey, "", a.now()
		s.Contacts[addr.String()] = c
		return nil
	})
	return key, err
}

// SendOptions are the optional fields of a message.
type SendOptions struct {
	Person    bool   // audience person: the recipient's models must not see it
	ThreadID  string // continue a thread; empty starts a new one
	InReplyTo string
	Role      string // A2A role; default user
}

// Send sends a text message and returns its envelope.
func (a *Agent) Send(ctx context.Context, address, text string, opt SendOptions) (protocol.Envelope, error) {
	to, err := parsePeer(a, address)
	if err != nil {
		return protocol.Envelope{}, err
	}
	if text == "" {
		return protocol.Envelope{}, errors.New("message text is empty")
	}
	thread := opt.ThreadID
	if thread == "" {
		thread = protocol.NewUUID()
	}
	audience := protocol.AudienceAgent
	if opt.Person {
		audience = protocol.AudiencePerson
	}
	role := opt.Role
	if role == "" {
		role = protocol.RoleUser
	}
	msgID := protocol.NewUUID()
	return a.send(ctx, protocol.Envelope{
		Kind: protocol.KindMessage, To: to.String(), ThreadID: thread, InReplyTo: opt.InReplyTo, Audience: audience,
		Message: &protocol.Message{Role: role, MessageID: msgID, Parts: []protocol.Part{protocol.TextPart(text)}},
	})
}

// Status reports the delivery state of a sent envelope.
func (a *Agent) Status(ctx context.Context, id string) (protocol.OutboxStatus, error) {
	return a.API.OutboxStatus(ctx, a.Address.Name, id)
}
