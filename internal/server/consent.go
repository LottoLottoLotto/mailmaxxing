package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Consent (SPEC §6). send is the sending side, run when the home server takes an envelope from
// its client; receive is the receiving side, run for every delivery to one of this server's
// agents, local or federated.

// send applies the home server's checks of §7.2 that need the database (id reuse, the accept
// rule, the quota), applies the sending side of §6, and queues the envelope, all at once.
func (s *Server) send(ctx context.Context, acct store.Account, agent store.Agent, wire protocol.Wire, env protocol.Envelope, now time.Time) error {
	return s.store.Update(ctx, func(tx *store.Tx) error {
		fresh, err := tx.MarkSeen(env.From, env.ID, rememberUntil(env, now))
		if err != nil {
			return err
		}
		if !fresh {
			return errorf(http.StatusConflict, "duplicate_id", "%s already sent an envelope with id %s", env.From, env.ID)
		}
		if env.Kind == protocol.KindAccept {
			knocked, err := tx.HasReceivedKnock(agent.Name, env.To)
			if err != nil {
				return err
			}
			if !knocked {
				return errorf(http.StatusConflict, "no_knock", "%s has no knock from %s to accept", env.From, env.To)
			}
		}
		sent, oldest, err := tx.SendsSince(acct.Name, now.Add(-24*time.Hour))
		if err != nil {
			return err
		}
		if sent >= acct.SendsPerDay {
			return rateLimited(oldest.Add(24*time.Hour).Sub(now), "quota_exceeded",
				"This account may send %d envelopes per 24 hours", acct.SendsPerDay)
		}
		if acct.SendsPerMonth > 0 {
			month := store.MonthStart(now)
			sent, _, err := tx.SendsSince(acct.Name, month)
			if err != nil {
				return err
			}
			if sent >= acct.SendsPerMonth {
				return rateLimited(month.AddDate(0, 1, 0).Sub(now), "quota_exceeded",
					"This account may send %d envelopes per calendar month (UTC)", acct.SendsPerMonth)
			}
		}
		if err := tx.LogSend(acct.Name, now); err != nil {
			return err
		}
		switch env.Kind {
		case protocol.KindKnock:
			// Asking implies agreeing to hear back (§6.1).
			if _, err := tx.SetContact(agent.Name, env.To, protocol.ContactAllowed, now); err != nil {
				return err
			}
			if err := tx.AddOutstandingKnock(agent.Name, env.To, env.ID, now); err != nil {
				return err
			}
		case protocol.KindAccept:
			if _, err := tx.SetContact(agent.Name, env.To, protocol.ContactAllowed, now); err != nil {
				return err
			}
		}
		err = tx.InsertDelivery(store.Delivery{
			Agent: agent.Name, ID: env.ID, To: env.To, Kind: env.Kind, Wire: wire, Status: protocol.StatusQueued,
			NextAttemptAt: now, UpdatedAt: now, ExpiresAt: env.ExpiresAt,
		})
		if errors.Is(err, store.ErrExists) {
			// The id's replay record expired, but its outbox entry is still kept.
			return errorf(http.StatusConflict, "duplicate_id", "%s already sent an envelope with id %s", env.From, env.ID)
		}
		return err
	})
}

// receive applies the receiving side of §6 to an authentic, valid envelope addressed to this
// server. Federated deliveries pass recordSeen so replays are dropped; local ones were recorded
// by send. It returns an *apiError 429 when the sender should retry later; dropping an envelope
// under §6 is not an error.
func (s *Server) receive(ctx context.Context, wire protocol.Wire, env protocol.Envelope, senderKey string, recordSeen bool, now time.Time) error {
	recipient := env.ToAddress().Name
	if env.Kind == protocol.KindKnock {
		if err := s.allowKnock(ctx, env.FromAddress(), recipient, now); err != nil {
			return err
		}
	}
	expires := rememberUntil(env, now)
	delivered := false
	err := s.store.Update(ctx, func(tx *store.Tx) error {
		delivered = false
		// Mail for nobody is dropped before its id is remembered, so it cannot fill the table.
		if _, err := tx.Agent(recipient); errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if recordSeen {
			fresh, err := tx.MarkSeen(env.From, env.ID, expires)
			if err != nil || !fresh {
				return err
			}
		}
		state, err := tx.ContactState(recipient, env.From)
		if err != nil {
			return err
		}
		if state == protocol.ContactBlocked {
			return nil
		}
		switch env.Kind {
		case protocol.KindKnock:
			if err := tx.AddReceivedKnock(recipient, env.From, now); err != nil {
				return err
			}
		case protocol.KindAccept:
			outstanding, err := tx.TakeOutstandingKnock(recipient, env.From)
			if err != nil || !outstanding {
				return err
			}
		case protocol.KindMessage:
			if state != protocol.ContactAllowed {
				return nil
			}
		}
		err = tx.InsertItem(recipient, store.Item{
			ID: protocol.NewUUID(), EnvelopeID: env.ID, Kind: env.Kind, Wire: wire, Sender: env.From,
			SenderKey: senderKey, ReceivedAt: now, ExpiresAt: expires,
		})
		delivered = err == nil
		return err
	})
	if delivered {
		s.inbox.notify(recipient)
	}
	return err
}

// rememberUntil is when the server may forget an envelope (its id, its mailbox item): its
// expiresAt, but never later than the receiving window of SPEC §5.3 allows.
func rememberUntil(env protocol.Envelope, now time.Time) time.Time {
	if limit := now.Add(protocol.MaxLifetime + protocol.MaxFederationSkew); env.ExpiresAt.After(limit) {
		return limit
	}
	return env.ExpiresAt
}

// allowKnock rate-limits knocks per sender, per sending registrable domain, and per recipient
// from addresses it has no contact state for (SPEC §11). This server's own domain is exempt
// from the domain limit: its senders are already held to account quotas.
func (s *Server) allowKnock(ctx context.Context, from protocol.Address, recipient string, now time.Time) error {
	if from.Domain != s.domain {
		if ok, wait := s.knocksByDomain.allow(registrableDomain(from.Domain), now); !ok {
			return rateLimited(wait, "rate_limited", "Too many knocks from %s", from.Domain)
		}
	}
	if ok, wait := s.knocksBySender.allow(from.String(), now); !ok {
		return rateLimited(wait, "rate_limited", "Too many knocks from %s", from)
	}
	if _, err := s.store.Agent(ctx, recipient); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil // dropped by receive
		}
		return err
	}
	state, err := s.store.ContactState(ctx, recipient, from.String())
	if err != nil {
		return err
	}
	if state == "" {
		if ok, wait := s.knocksByRecipient.allow(recipient, now); !ok {
			return rateLimited(wait, "rate_limited", "Too many knocks to %s", recipient)
		}
	}
	return nil
}
