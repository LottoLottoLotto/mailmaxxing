package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Usage and abuse controls: send counts, top senders and blocked domains.

// Usage is how much an account sent.
type Usage struct {
	SentLast24h   int
	SentThisMonth int
}

// Usage counts an account's sends in the last 24 hours and in now's calendar month (UTC).
func (s *Store) Usage(ctx context.Context, account string, now time.Time) (Usage, error) {
	var u Usage
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(sum(sent_at >= ?), 0), coalesce(sum(sent_at >= ?), 0)
		FROM send_log WHERE account = ?`, ms(now.Add(-24*time.Hour)), ms(MonthStart(now)), account).
		Scan(&u.SentLast24h, &u.SentThisMonth)
	return u, err
}

// SenderCount is how many envelopes an account sent.
type SenderCount struct {
	Account string
	Sent    int
}

// TopSenders returns the limit accounts that sent the most since since, most first. The send
// log reaches back at least SendLogWindow.
func (s *Store) TopSenders(ctx context.Context, since time.Time, limit int) ([]SenderCount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT account, count(*) AS n FROM send_log WHERE sent_at >= ?
		GROUP BY account ORDER BY n DESC, account LIMIT ?`, ms(since), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SenderCount{}
	for rows.Next() {
		var c SenderCount
		if err := rows.Scan(&c.Account, &c.Sent); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// BlockedDomain is a domain the server refuses to exchange mail with. The entry also covers
// the domain's subdomains and, unless it names a port, every port.
type BlockedDomain struct {
	Domain    string
	Reason    string
	CreatedAt time.Time
}

// BlockDomain blocks domain, or changes the reason of an existing block, and drops the
// undelivered mail and received knocks the server's agents have from the domains it covers.
func (s *Store) BlockDomain(ctx context.Context, domain, reason string, now time.Time) (BlockedDomain, error) {
	var b BlockedDomain
	err := s.Update(ctx, func(tx *Tx) error {
		if _, err := tx.tx.ExecContext(ctx, `INSERT INTO blocked_domains (domain, reason, created_at) VALUES (?, ?, ?)
			ON CONFLICT (domain) DO UPDATE SET reason = excluded.reason`, domain, reason, ms(now)); err != nil {
			return err
		}
		var created int64
		if err := tx.tx.QueryRowContext(ctx, `SELECT domain, reason, created_at FROM blocked_domains WHERE domain = ?`, domain).
			Scan(&b.Domain, &b.Reason, &created); err != nil {
			return err
		}
		b.CreatedAt = fromMS(created)
		return tx.dropFromDomain(domain)
	})
	return b, err
}

// dropFromDomain applies DropFrom to every sender on a domain the blocked entry covers.
func (t *Tx) dropFromDomain(blocked string) error {
	rows, err := t.tx.QueryContext(t.ctx, `SELECT agent, sender FROM mailbox UNION SELECT agent, sender FROM received_knocks`)
	if err != nil {
		return err
	}
	type pair struct{ agent, sender string }
	var drop []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.agent, &p.sender); err != nil {
			rows.Close()
			return err
		}
		if _, domain, ok := strings.Cut(p.sender, "@"); ok && covers(blocked, domain) {
			drop = append(drop, p)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range drop {
		if err := t.DropFrom(p.agent, p.sender); err != nil {
			return err
		}
	}
	return nil
}

// UnblockDomain removes a block; ErrNotFound if domain is not blocked itself.
func (s *Store) UnblockDomain(ctx context.Context, domain string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM blocked_domains WHERE domain = ?`, domain)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// BlockedDomains lists the blocked domains by name.
func (s *Store) BlockedDomains(ctx context.Context) ([]BlockedDomain, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT domain, reason, created_at FROM blocked_domains ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BlockedDomain{}
	for rows.Next() {
		var b BlockedDomain
		var created int64
		if err := rows.Scan(&b.Domain, &b.Reason, &created); err != nil {
			return nil, err
		}
		b.CreatedAt = fromMS(created)
		out = append(out, b)
	}
	return out, rows.Err()
}

// DomainBlocked reports whether a blocked entry covers domain: the domain itself, the domain
// without its port, or a parent domain.
func (s *Store) DomainBlocked(ctx context.Context, domain string) (bool, error) {
	candidates := []any{domain}
	host := hostOf(domain)
	for h := host; h != ""; {
		if h != domain {
			candidates = append(candidates, h)
		}
		_, parent, ok := strings.Cut(h, ".")
		if !ok {
			break
		}
		h = parent
	}
	var found string
	err := s.db.QueryRowContext(ctx, `SELECT domain FROM blocked_domains WHERE domain IN (?`+
		strings.Repeat(", ?", len(candidates)-1)+`) LIMIT 1`, candidates...).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// covers reports whether the blocked entry applies to domain, by the rule of DomainBlocked.
func covers(blocked, domain string) bool {
	if blocked == domain {
		return true
	}
	if strings.Contains(blocked, ":") {
		return false
	}
	host := hostOf(domain)
	return host == blocked || strings.HasSuffix(host, "."+blocked)
}

func hostOf(domain string) string {
	if i := strings.LastIndexByte(domain, ':'); i >= 0 {
		return domain[:i]
	}
	return domain
}
