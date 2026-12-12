package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Contacts and knocks

// ContactState returns the agent's state for address, or "" if it has none.
func (t *Tx) ContactState(agent, address string) (string, error) {
	return contactState(t.ctx, t.tx, agent, address)
}

// ContactState returns the agent's state for address, or "" if it has none.
func (s *Store) ContactState(ctx context.Context, agent, address string) (string, error) {
	return contactState(ctx, s.db, agent, address)
}

func contactState(ctx context.Context, q querier, agent, address string) (string, error) {
	var state string
	err := q.QueryRowContext(ctx, `SELECT state FROM contacts WHERE agent = ? AND address = ?`, agent, address).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return state, err
}

// SetContact sets the agent's state for address.
func (t *Tx) SetContact(agent, address, state string, now time.Time) (protocol.Contact, error) {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO contacts (agent, address, state, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (agent, address) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`,
		agent, address, state, ms(now))
	return protocol.Contact{Address: address, State: state, UpdatedAt: fromMS(ms(now))}, err
}

// DeleteContact forgets address: its contact state and the agent's outstanding knock to it.
func (t *Tx) DeleteContact(agent, address string) error {
	for _, q := range []string{
		`DELETE FROM contacts WHERE agent = ? AND address = ?`,
		`DELETE FROM outstanding_knocks WHERE agent = ? AND recipient = ?`,
	} {
		if _, err := t.tx.ExecContext(t.ctx, q, agent, address); err != nil {
			return err
		}
	}
	return nil
}

// AddOutstandingKnock records that agent knocked on recipient, replacing an older knock.
func (t *Tx) AddOutstandingKnock(agent, recipient, envelopeID string, now time.Time) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO outstanding_knocks (agent, recipient, envelope_id, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (agent, recipient) DO UPDATE SET envelope_id = excluded.envelope_id, created_at = excluded.created_at`,
		agent, recipient, envelopeID, ms(now))
	return err
}

// TakeOutstandingKnock clears agent's outstanding knock to recipient, reporting whether there was one.
func (t *Tx) TakeOutstandingKnock(agent, recipient string) (bool, error) {
	res, err := t.tx.ExecContext(t.ctx, `DELETE FROM outstanding_knocks WHERE agent = ? AND recipient = ?`, agent, recipient)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AddReceivedKnock records that agent received a knock from sender.
func (t *Tx) AddReceivedKnock(agent, sender string, now time.Time) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO received_knocks (agent, sender, received_at) VALUES (?, ?, ?)
		ON CONFLICT (agent, sender) DO UPDATE SET received_at = excluded.received_at`, agent, sender, ms(now))
	return err
}

// HasReceivedKnock reports whether agent received a knock from sender.
func (t *Tx) HasReceivedKnock(agent, sender string) (bool, error) {
	var n int
	err := t.tx.QueryRowContext(t.ctx, `SELECT count(*) FROM received_knocks WHERE agent = ? AND sender = ?`, agent, sender).Scan(&n)
	return n > 0, err
}

// DropFrom deletes the undelivered mail and received knock the agent has from sender.
func (t *Tx) DropFrom(agent, sender string) error {
	for _, q := range []string{
		`DELETE FROM mailbox WHERE agent = ? AND sender = ?`,
		`DELETE FROM received_knocks WHERE agent = ? AND sender = ?`,
	} {
		if _, err := t.tx.ExecContext(t.ctx, q, agent, sender); err != nil {
			return err
		}
	}
	return nil
}

// Contacts returns the agent's contact list and outstanding knocks.
func (s *Store) Contacts(ctx context.Context, agent string) (protocol.ContactList, error) {
	list := protocol.ContactList{Contacts: []protocol.Contact{}, OutstandingKnocks: []protocol.OutstandingKnock{}}
	rows, err := s.db.QueryContext(ctx, `SELECT address, state, updated_at FROM contacts WHERE agent = ? ORDER BY address`, agent)
	if err != nil {
		return list, err
	}
	defer rows.Close()
	for rows.Next() {
		var c protocol.Contact
		var updated int64
		if err := rows.Scan(&c.Address, &c.State, &updated); err != nil {
			return list, err
		}
		c.UpdatedAt = fromMS(updated)
		list.Contacts = append(list.Contacts, c)
	}
	if err := rows.Err(); err != nil {
		return list, err
	}
	knocks, err := s.db.QueryContext(ctx, `SELECT recipient, envelope_id, created_at FROM outstanding_knocks
		WHERE agent = ? ORDER BY created_at, recipient`, agent)
	if err != nil {
		return list, err
	}
	defer knocks.Close()
	for knocks.Next() {
		var k protocol.OutstandingKnock
		var created int64
		if err := knocks.Scan(&k.To, &k.ID, &created); err != nil {
			return list, err
		}
		k.CreatedAt = fromMS(created)
		list.OutstandingKnocks = append(list.OutstandingKnocks, k)
	}
	return list, knocks.Err()
}

// Mailbox

// Item is one envelope delivered to an agent's mailbox.
type Item struct {
	ID         string
	EnvelopeID string
	Kind       string
	Wire       protocol.Wire
	Sender     string
	SenderKey  string
	ReceivedAt time.Time
	ExpiresAt  time.Time
}

// InsertItem adds an item to the agent's mailbox.
func (t *Tx) InsertItem(agent string, it Item) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO mailbox (id, agent, envelope_id, kind, envelope, signature, sender, sender_key, received_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		it.ID, agent, it.EnvelopeID, it.Kind, it.Wire.Envelope, it.Wire.Signature, it.Sender, it.SenderKey, ms(it.ReceivedAt), ms(it.ExpiresAt))
	return err
}

// Inbox returns up to limit unexpired items of the agent's mailbox, oldest first.
func (s *Store) Inbox(ctx context.Context, agent string, limit int, now time.Time) ([]protocol.InboxItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, envelope, signature, sender, sender_key, received_at FROM mailbox
		WHERE agent = ? AND expires_at > ? ORDER BY seq LIMIT ?`, agent, ms(now), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []protocol.InboxItem{}
	for rows.Next() {
		var it protocol.InboxItem
		var received int64
		if err := rows.Scan(&it.ID, &it.Envelope, &it.Signature, &it.From.Address, &it.From.PublicKey, &received); err != nil {
			return nil, err
		}
		it.ReceivedAt = fromMS(received)
		items = append(items, it)
	}
	return items, rows.Err()
}

// Ack deletes the given items from the agent's mailbox and returns how many existed.
func (s *Store) Ack(ctx context.Context, agent string, ids []string) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	args := make([]any, 0, len(ids)+1)
	args = append(args, agent)
	for _, id := range ids {
		args = append(args, id)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM mailbox WHERE agent = ? AND id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)`, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// Outbox

// Delivery is one envelope an agent sent, and the state of its delivery.
type Delivery struct {
	Agent         string
	ID            string
	To            string
	Kind          string
	Wire          protocol.Wire
	Status        string
	Attempts      int
	NextAttemptAt time.Time
	LastError     string
	UpdatedAt     time.Time
	ExpiresAt     time.Time
}

// InsertDelivery queues a delivery; ErrExists if the agent already has one with that id.
func (t *Tx) InsertDelivery(d Delivery) error {
	res, err := t.tx.ExecContext(t.ctx, `INSERT INTO outbox (agent, id, recipient, kind, envelope, signature, status, attempts,
		next_attempt_at, last_error, updated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (agent, id) DO NOTHING`,
		d.Agent, d.ID, d.To, d.Kind, d.Wire.Envelope, d.Wire.Signature, d.Status, d.Attempts,
		ms(d.NextAttemptAt), d.LastError, ms(d.UpdatedAt), ms(d.ExpiresAt))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmp.Or(err, ErrExists)
	}
	return nil
}

const deliveryColumns = `agent, id, recipient, kind, envelope, signature, status, attempts, next_attempt_at, last_error, updated_at, expires_at`

func scanDelivery(row interface{ Scan(...any) error }) (Delivery, error) {
	var d Delivery
	var next, updated, expires int64
	err := row.Scan(&d.Agent, &d.ID, &d.To, &d.Kind, &d.Wire.Envelope, &d.Wire.Signature, &d.Status, &d.Attempts,
		&next, &d.LastError, &updated, &expires)
	d.NextAttemptAt, d.UpdatedAt, d.ExpiresAt = fromMS(next), fromMS(updated), fromMS(expires)
	return d, err
}

// Delivery returns one of the agent's deliveries, or ErrNotFound.
func (s *Store) Delivery(ctx context.Context, agent, id string) (Delivery, error) {
	d, err := scanDelivery(s.db.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM outbox WHERE agent = ? AND id = ?`, agent, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Delivery{}, ErrNotFound
	}
	return d, err
}

// ClaimDue returns up to limit queued deliveries whose next attempt is due, counting an attempt
// for each and leasing them until leaseUntil so no other pass picks them up meanwhile.
func (s *Store) ClaimDue(ctx context.Context, now, leaseUntil time.Time, limit int) ([]Delivery, error) {
	var out []Delivery
	err := s.Update(ctx, func(tx *Tx) error {
		rows, err := tx.tx.QueryContext(ctx, `SELECT `+deliveryColumns+` FROM outbox
			WHERE status = 'queued' AND next_attempt_at <= ? ORDER BY next_attempt_at LIMIT ?`, ms(now), limit)
		if err != nil {
			return err
		}
		for rows.Next() {
			d, err := scanDelivery(rows)
			if err != nil {
				rows.Close()
				return err
			}
			d.Attempts++
			out = append(out, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, d := range out {
			if _, err := tx.tx.ExecContext(ctx, `UPDATE outbox SET attempts = ?, next_attempt_at = ? WHERE agent = ? AND id = ?`,
				d.Attempts, ms(leaseUntil), d.Agent, d.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// NextDue returns when the earliest queued delivery is due, if any is queued.
func (s *Store) NextDue(ctx context.Context) (time.Time, bool, error) {
	var next sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT min(next_attempt_at) FROM outbox WHERE status = 'queued'`).Scan(&next)
	if err != nil || !next.Valid {
		return time.Time{}, false, err
	}
	return fromMS(next.Int64), true, nil
}

// RetryDelivery schedules another attempt.
func (s *Store) RetryDelivery(ctx context.Context, agent, id string, next time.Time, lastError string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE outbox SET next_attempt_at = ?, last_error = ?, updated_at = ?
		WHERE agent = ? AND id = ? AND status = 'queued'`, ms(next), lastError, ms(now), agent, id)
	return err
}

// FinishDelivery records a final status (delivered or failed) and drops the stored envelope,
// which is no longer needed.
func (s *Store) FinishDelivery(ctx context.Context, agent, id, status, lastError string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE outbox SET status = ?, last_error = ?, updated_at = ?, envelope = '', signature = ''
		WHERE agent = ? AND id = ? AND status = 'queued'`, status, lastError, ms(now), agent, id)
	return err
}
