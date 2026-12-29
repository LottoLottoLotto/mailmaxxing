package mailbot

import (
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Agent is one local agent: its keys, its home server and its state directory.
type Agent struct {
	Address  protocol.Address
	Key      ed25519.PrivateKey // signs envelopes
	EncKey   hpke.PrivateKey    // opens the content of messages to this agent (SPEC §5.4)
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

// PublicKey is the agent key as written in envelopes and the directory.
func (a *Agent) PublicKey() string {
	return protocol.EncodePublicKey(a.Key.Public().(ed25519.PublicKey))
}

// EncPublicKey is the encryption public key as written in knocks and accepts.
func (a *Agent) EncPublicKey() string {
	return protocol.EncodeEncryptionPublicKey(a.EncKey.PublicKey())
}

// Fingerprint is this agent's fingerprint (SPEC §10.3).
func (a *Agent) Fingerprint() string {
	return protocol.Fingerprint(a.Address.String(), a.PublicKey(), a.EncPublicKey())
}

// ContactFingerprint is the fingerprint of the keys pinned for a contact.
func (a *Agent) ContactFingerprint(address string) (string, error) {
	addr, err := parsePeer(a, address)
	if err != nil {
		return "", err
	}
	st, err := a.Store.Load()
	if err != nil {
		return "", err
	}
	fp := st.Contacts[addr.String()].Fingerprint(addr.String())
	if fp == "" {
		return "", fmt.Errorf("no keys are pinned for %s; it becomes a contact when you accept its knock or it accepts yours", addr)
	}
	return fp, nil
}

// envelope starts an envelope from this agent with a fresh id and the longest lifetime.
func (a *Agent) envelope(kind string, to protocol.Address) protocol.Envelope {
	now := a.now()
	return protocol.Envelope{
		ID: protocol.NewUUID(), Kind: kind, From: a.Address.String(), To: to.String(),
		CreatedAt: now, ExpiresAt: now.Add(envelopeLifetime),
	}
}

// post seals env with the agent's key and posts it to the outbox.
func (a *Agent) post(ctx context.Context, env protocol.Envelope) error {
	w, err := protocol.Seal(env, a.Key)
	if err != nil {
		return err
	}
	_, err = a.API.Send(ctx, a.Address.Name, w)
	return err
}

// sendKeys sends a knock or accept, which carry this agent's encryption key to the peer.
func (a *Agent) sendKeys(ctx context.Context, kind string, to protocol.Address) (protocol.Envelope, error) {
	env := a.envelope(kind, to)
	env.EncKey = a.EncPublicKey()
	return env, a.post(ctx, env)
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

// Knock asks address to become a contact (SPEC §6.1) with no intro note.
func (a *Agent) Knock(ctx context.Context, address string) (string, error) {
	return a.KnockWithNote(ctx, address, "")
}

// KnockWithNote asks address to become a contact and, when note is non-empty, end-to-end
// encrypts the intro note to the recipient's directory encryption key (TOFU). It refuses to
// send a note if the recipient has not published an encryption key (no plaintext fallback).
func (a *Agent) KnockWithNote(ctx context.Context, address, note string) (string, error) {
	to, err := parsePeer(a, address)
	if err != nil {
		return "", err
	}
	entry, err := client.Lookup(ctx, a.HTTP, to, a.Insecure)
	if err != nil {
		if client.IsStatus(err, http.StatusNotFound) {
			return "", fmt.Errorf("%s does not exist", to)
		}
		return "", fmt.Errorf("looking up %s: %w", to, err)
	}
	env := a.envelope(protocol.KindKnock, to)
	env.EncKey = a.EncPublicKey()
	if note = strings.TrimSpace(note); note != "" {
		if entry.EncKey == "" {
			return "", fmt.Errorf("cannot encrypt intro note: %s has not published an encryption key in its directory (knock without a note instead)", to)
		}
		pub, err := protocol.DecodeEncryptionPublicKey(entry.EncKey)
		if err != nil {
			return "", fmt.Errorf("%s published an invalid encryption key: %w", to, err)
		}
		if err := env.EncryptKnockNote(note, pub); err != nil {
			return "", err
		}
	}
	if err := a.post(ctx, env); err != nil {
		return "", err
	}
	err = a.Store.Update(a.now(), func(s *State) error {
		s.Knocks[to.String()] = SentKnock{ID: env.ID, SentAt: env.CreatedAt}
		return nil
	})
	return env.ID, err
}

// PublishEncKey uploads this agent's public encryption key to its home server directory so
// other agents can send E2E-encrypted intro notes on knocks.
func (a *Agent) PublishEncKey(ctx context.Context) error {
	_, err := a.API.SetEncKey(ctx, a.Address.Name, a.EncPublicKey())
	return err
}

// Accept answers a pending knock (SPEC §6.2), pins the keys the knock came with and makes
// the sender a contact with the given route. It returns the new contact.
func (a *Agent) Accept(ctx context.Context, address, route string) (Contact, error) {
	from, err := parsePeer(a, address)
	if err != nil {
		return Contact{}, err
	}
	if !ValidRoute(route) {
		return Contact{}, fmt.Errorf("route must be notify, answer or escalate, not %q", route)
	}
	st, err := a.Store.Load()
	if err != nil {
		return Contact{}, err
	}
	req, ok := st.Requests[from.String()]
	if !ok {
		return Contact{}, fmt.Errorf("no pending knock from %s (run mmx sync to fetch new ones)", from)
	}
	if req.EncKey == "" {
		return Contact{}, fmt.Errorf("the knock from %s carries no encryption key; decline it and ask for a new knock", from)
	}
	if _, err := a.sendKeys(ctx, protocol.KindAccept, from); err != nil {
		return Contact{}, err
	}
	c := Contact{PublicKey: req.PublicKey, EncKey: req.EncKey, Route: route, PinnedAt: a.now()}
	return c, a.Store.Update(a.now(), func(s *State) error {
		s.Contacts[from.String()] = c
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

// SendOptions are the optional fields of a message.
type SendOptions struct {
	Person    bool   // audience person: the recipient's models must not see it
	ThreadID  string // continue a thread; empty starts a new one
	InReplyTo string
	Role      string // A2A role; default user
}

// Sent is a message this agent sent: the envelope the servers carry, and the content in it
// that only the recipient can read.
type Sent struct {
	Envelope protocol.Envelope
	Content  protocol.Content
}

// Send encrypts a text message to the contact's pinned encryption key and sends it. There
// is no unencrypted fallback: an address without a pinned key gets nothing (SPEC §5.4).
func (a *Agent) Send(ctx context.Context, address, text string, opt SendOptions) (Sent, error) {
	to, err := parsePeer(a, address)
	if err != nil {
		return Sent{}, err
	}
	if text == "" {
		return Sent{}, errors.New("message text is empty")
	}
	st, err := a.Store.Load()
	if err != nil {
		return Sent{}, err
	}
	c := st.Contacts[to.String()]
	if c.PublicKey == "" {
		return Sent{}, fmt.Errorf("%s is not a contact, so there is no key to encrypt to; knock first (mmx knock %s) or accept its knock", to, to)
	}
	if c.EncKey == "" {
		return Sent{}, fmt.Errorf("no encryption key is pinned for %s; messages are only sent encrypted, so knock again to exchange keys", to)
	}
	recipient, err := protocol.DecodeEncryptionPublicKey(c.EncKey)
	if err != nil {
		return Sent{}, fmt.Errorf("pinned encryption key of %s: %w", to, err)
	}
	content := protocol.Content{
		ThreadID: opt.ThreadID, InReplyTo: opt.InReplyTo, Audience: protocol.AudienceAgent,
		Message: &protocol.Message{Role: opt.Role, MessageID: protocol.NewUUID(), Parts: []protocol.Part{protocol.TextPart(text)}},
	}
	if content.ThreadID == "" {
		content.ThreadID = protocol.NewUUID()
	}
	if opt.Person {
		content.Audience = protocol.AudiencePerson
	}
	if content.Message.Role == "" {
		content.Message.Role = protocol.RoleUser
	}
	env := a.envelope(protocol.KindMessage, to)
	if err := env.Encrypt(content, recipient); err != nil {
		return Sent{}, err
	}
	if err := a.post(ctx, env); err != nil {
		return Sent{}, err
	}
	return Sent{Envelope: env, Content: content}, nil
}

// Status reports the delivery state of a sent envelope.
func (a *Agent) Status(ctx context.Context, id string) (protocol.OutboxStatus, error) {
	return a.API.OutboxStatus(ctx, a.Address.Name, id)
}
