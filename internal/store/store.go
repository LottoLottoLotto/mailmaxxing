// Package store keeps a server's state in SQLite: accounts, agents, contacts, mailboxes,
// the outbox and replay protection.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
)

// Store is the server database. It is safe for concurrent use.
type Store struct {
	db *sql.DB
}

// querier is what *sql.DB and *sql.Tx share, so queries are written once for both.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Open opens (creating if needed) the database at path and brings its schema up to date.
func Open(ctx context.Context, path string) (*Store, error) {
	// Transactions take the write lock up front (_txlock=immediate), so a transaction that
	// reads before it writes waits on busy_timeout instead of failing to upgrade its lock.
	dsn := path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" +
		"&_pragma=foreign_keys(1)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, file := range files {
		base := strings.TrimPrefix(file, "migrations/")
		prefix, _, _ := strings.Cut(base, "_")
		version, err := strconv.Atoi(prefix)
		if err != nil {
			return fmt.Errorf("migration %s: name must start with a number", base)
		}
		script, err := migrations.ReadFile(file)
		if err != nil {
			return err
		}
		if err := applyMigration(ctx, db, version, string(script)); err != nil {
			return fmt.Errorf("migration %s: %w", base, err)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, version int, script string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var applied int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied); err != nil {
		return err
	}
	if applied > 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, script); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		version, ms(time.Now())); err != nil {
		return err
	}
	return tx.Commit()
}

// Tx is a write transaction; see Update.
type Tx struct {
	ctx context.Context
	tx  *sql.Tx
}

// Update runs fn in one write transaction, committing if fn returns nil.
func (s *Store) Update(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(&Tx{ctx: ctx, tx: tx}); err != nil {
		return err
	}
	return tx.Commit()
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

// Accounts

// Account is a principal that owns agents and authenticates with tokens.
type Account struct {
	Name        string
	MaxAgents   int
	SendsPerDay int
	// SendsPerMonth caps sends per calendar month in UTC; 0 means no monthly limit.
	SendsPerMonth int
	// Suspended accounts' tokens are refused; their agents still receive mail.
	Suspended       bool
	SuspendedReason string
	// LimitsLocked keeps the operator's limits: PutAccount does not change them.
	LimitsLocked bool
	CreatedAt    time.Time
}

const accountColumns = `name, max_agents, sends_per_day, sends_per_month, suspended, suspended_reason, limits_locked, created_at`

func scanAccount(row interface{ Scan(...any) error }, extra ...any) (Account, error) {
	var a Account
	var created int64
	err := row.Scan(append([]any{&a.Name, &a.MaxAgents, &a.SendsPerDay, &a.SendsPerMonth, &a.Suspended, &a.SuspendedReason,
		&a.LimitsLocked, &created}, extra...)...)
	a.CreatedAt = fromMS(created)
	return a, err
}

// MonthStart is the start of now's calendar month in UTC, when monthly allowances reset.
func MonthStart(now time.Time) time.Time {
	y, m, _ := now.UTC().Date()
	return time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
}

// AccountSummary is an account with counts, for listing.
type AccountSummary struct {
	Account
	Agents int
	Tokens int
}

// AddAccount creates an account; ErrExists if the name is taken.
func (s *Store) AddAccount(ctx context.Context, a Account) error {
	return s.Update(ctx, func(tx *Tx) error {
		var n int
		if err := tx.tx.QueryRowContext(ctx, `SELECT count(*) FROM accounts WHERE name = ?`, a.Name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrExists
		}
		_, err := tx.tx.ExecContext(ctx, `INSERT INTO accounts (name, max_agents, sends_per_day, sends_per_month, created_at) VALUES (?, ?, ?, ?, ?)`,
			a.Name, a.MaxAgents, a.SendsPerDay, a.SendsPerMonth, ms(a.CreatedAt))
		return err
	})
}

// Account returns one account; ErrNotFound if there is none.
func (s *Store) Account(ctx context.Context, name string) (Account, error) {
	return getAccount(ctx, s.db, name)
}

// SetLimits changes an account's limits and their lock; ErrNotFound if there is no such account.
func (s *Store) SetLimits(ctx context.Context, a Account) error {
	res, err := s.db.ExecContext(ctx, `UPDATE accounts SET max_agents = ?, sends_per_day = ?, sends_per_month = ?, limits_locked = ? WHERE name = ?`,
		a.MaxAgents, a.SendsPerDay, a.SendsPerMonth, a.LimitsLocked, a.Name)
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

// PutAccount creates the account with a's limits or, if it exists and its limits are not
// locked, changes its limits to a's. It reports whether it created the account.
func (s *Store) PutAccount(ctx context.Context, a Account) (bool, error) {
	created := false
	err := s.Update(ctx, func(tx *Tx) error {
		if _, err := tx.account(a.Name); err == nil {
			_, err := tx.tx.ExecContext(ctx, `UPDATE accounts SET max_agents = ?, sends_per_day = ?, sends_per_month = ?
				WHERE name = ? AND NOT limits_locked`, a.MaxAgents, a.SendsPerDay, a.SendsPerMonth, a.Name)
			return err
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		_, err := tx.tx.ExecContext(ctx, `INSERT INTO accounts (name, max_agents, sends_per_day, sends_per_month, created_at) VALUES (?, ?, ?, ?, ?)`,
			a.Name, a.MaxAgents, a.SendsPerDay, a.SendsPerMonth, ms(a.CreatedAt))
		created = err == nil
		return err
	})
	return created, err
}

// SetLimitsLocked locks or unlocks an account's limits; ErrNotFound if there is no such account.
func (s *Store) SetLimitsLocked(ctx context.Context, name string, locked bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE accounts SET limits_locked = ? WHERE name = ?`, locked, name)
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

// SetSuspended suspends the account with reason, or lifts its suspension (clearing the reason);
// ErrNotFound if there is no such account.
func (s *Store) SetSuspended(ctx context.Context, name string, suspended bool, reason string) error {
	if !suspended {
		reason = ""
	}
	res, err := s.db.ExecContext(ctx, `UPDATE accounts SET suspended = ?, suspended_reason = ? WHERE name = ?`, suspended, reason, name)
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

// RevokeTokens deletes all of an account's tokens and returns how many there were; ErrNotFound
// if there is no such account.
func (s *Store) RevokeTokens(ctx context.Context, name string) (int, error) {
	var n int64
	err := s.Update(ctx, func(tx *Tx) error {
		if _, err := tx.account(name); err != nil {
			return err
		}
		res, err := tx.tx.ExecContext(ctx, `DELETE FROM tokens WHERE account = ?`, name)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return int(n), err
}

// NewToken issues a new API token for account and returns it; only its hash is stored.
func (s *Store) NewToken(ctx context.Context, account string, now time.Time) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	err := s.Update(ctx, func(tx *Tx) error {
		if _, err := tx.account(account); err != nil {
			return err
		}
		_, err := tx.tx.ExecContext(ctx, `INSERT INTO tokens (hash, account, created_at) VALUES (?, ?, ?)`,
			tokenHash(token), account, ms(now))
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

const summaryQuery = `SELECT ` + accountColumns + `,
	(SELECT count(*) FROM agents g WHERE g.account = accounts.name AND g.deleted_at IS NULL),
	(SELECT count(*) FROM tokens t WHERE t.account = accounts.name)
	FROM accounts`

func scanSummary(row interface{ Scan(...any) error }) (AccountSummary, error) {
	var a AccountSummary
	var err error
	a.Account, err = scanAccount(row, &a.Agents, &a.Tokens)
	return a, err
}

// Accounts lists all accounts by name.
func (s *Store) Accounts(ctx context.Context) ([]AccountSummary, error) {
	rows, err := s.db.QueryContext(ctx, summaryQuery+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccountSummary
	for rows.Next() {
		a, err := scanSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AccountSummary returns one account with its counts; ErrNotFound if there is none.
func (s *Store) AccountSummary(ctx context.Context, name string) (AccountSummary, error) {
	a, err := scanSummary(s.db.QueryRowContext(ctx, summaryQuery+` WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return AccountSummary{}, ErrNotFound
	}
	return a, err
}

// RemoveAccount deletes an account, its tokens, and all its agents (whose names stay reserved).
func (s *Store) RemoveAccount(ctx context.Context, name string, now time.Time) error {
	return s.Update(ctx, func(tx *Tx) error {
		if _, err := tx.account(name); err != nil {
			return err
		}
		agents, err := listAgents(ctx, tx.tx, name)
		if err != nil {
			return err
		}
		for _, a := range agents {
			if err := tx.DeleteAgent(a.Name, now); err != nil {
				return err
			}
		}
		for _, q := range []string{
			`DELETE FROM tokens WHERE account = ?`,
			`DELETE FROM send_log WHERE account = ?`,
			`DELETE FROM accounts WHERE name = ?`,
		} {
			if _, err := tx.tx.ExecContext(ctx, q, name); err != nil {
				return err
			}
		}
		return nil
	})
}

// Authenticate returns the account a token belongs to, or ErrNotFound.
func (s *Store) Authenticate(ctx context.Context, token string, now time.Time) (Account, error) {
	hash := tokenHash(token)
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT account FROM tokens WHERE hash = ?`, hash).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	if err != nil {
		return Account{}, err
	}
	// Recording use at most once a minute keeps authenticated reads from becoming writes.
	if _, err := s.db.ExecContext(ctx, `UPDATE tokens SET last_used_at = ? WHERE hash = ? AND (last_used_at IS NULL OR last_used_at < ?)`,
		ms(now), hash, ms(now.Add(-time.Minute))); err != nil {
		return Account{}, err
	}
	return getAccount(ctx, s.db, name)
}

func (t *Tx) account(name string) (Account, error) { return getAccount(t.ctx, t.tx, name) }

func getAccount(ctx context.Context, q querier, name string) (Account, error) {
	a, err := scanAccount(q.QueryRowContext(ctx, `SELECT `+accountColumns+` FROM accounts WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	return a, err
}

// Agents

// Agent is a live (not deleted) agent.
type Agent struct {
	Name      string
	Account   string
	PublicKey string
	EncKey    string
	CreatedAt time.Time
}

// Agent returns a live agent by name, or ErrNotFound.
func (s *Store) Agent(ctx context.Context, name string) (Agent, error) {
	return getAgent(ctx, s.db, name)
}

// Agent returns a live agent by name, or ErrNotFound.
func (t *Tx) Agent(name string) (Agent, error) { return getAgent(t.ctx, t.tx, name) }

func getAgent(ctx context.Context, q querier, name string) (Agent, error) {
	var a Agent
	var created int64
	err := q.QueryRowContext(ctx, `SELECT name, account, public_key, enc_key, created_at FROM agents WHERE name = ? AND deleted_at IS NULL`, name).
		Scan(&a.Name, &a.Account, &a.PublicKey, &a.EncKey, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Agent{}, ErrNotFound
	}
	a.CreatedAt = fromMS(created)
	return a, err
}

// Agents lists an account's live agents by name.
func (s *Store) Agents(ctx context.Context, account string) ([]Agent, error) {
	return listAgents(ctx, s.db, account)
}

func listAgents(ctx context.Context, q querier, account string) ([]Agent, error) {
	rows, err := q.QueryContext(ctx, `SELECT name, account, public_key, enc_key, created_at FROM agents
		WHERE account = ? AND deleted_at IS NULL ORDER BY name`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		var a Agent
		var created int64
		if err := rows.Scan(&a.Name, &a.Account, &a.PublicKey, &a.EncKey, &created); err != nil {
			return nil, err
		}
		a.CreatedAt = fromMS(created)
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountAgents counts an account's live agents.
func (t *Tx) CountAgents(account string) (int, error) {
	var n int
	err := t.tx.QueryRowContext(t.ctx, `SELECT count(*) FROM agents WHERE account = ? AND deleted_at IS NULL`, account).Scan(&n)
	return n, err
}

// CreateAgent inserts an agent; ErrExists if the name was ever used.
func (t *Tx) CreateAgent(a Agent) error {
	var n int
	if err := t.tx.QueryRowContext(t.ctx, `SELECT count(*) FROM agents WHERE name = ?`, a.Name).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrExists
	}
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO agents (name, account, public_key, enc_key, created_at) VALUES (?, ?, ?, ?, ?)`,
		a.Name, a.Account, a.PublicKey, a.EncKey, ms(a.CreatedAt))
	return err
}

// SetAgentEncKey updates the public encryption key published in the directory for a live agent.
func (t *Tx) SetAgentEncKey(name, encKey string) error {
	res, err := t.tx.ExecContext(t.ctx, `UPDATE agents SET enc_key = ? WHERE name = ? AND deleted_at IS NULL`, encKey, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AgentCreationsSince counts the agents an account created at or after since, deleted ones
// included, and returns the oldest of those creations.
func (t *Tx) AgentCreationsSince(account string, since time.Time) (int, time.Time, error) {
	var n int
	var oldest sql.NullInt64
	err := t.tx.QueryRowContext(t.ctx, `SELECT count(*), min(created_at) FROM agents WHERE account = ? AND created_at >= ?`,
		account, ms(since)).Scan(&n, &oldest)
	if err != nil || !oldest.Valid {
		return n, time.Time{}, err
	}
	return n, fromMS(oldest.Int64), nil
}

// ReleaseAgentName forgets a deleted agent so its name can be registered again. It returns
// ErrNotFound if the name was never used and ErrExists if its agent is live.
func (s *Store) ReleaseAgentName(ctx context.Context, name string) error {
	return s.Update(ctx, func(tx *Tx) error {
		var deleted sql.NullInt64
		err := tx.tx.QueryRowContext(ctx, `SELECT deleted_at FROM agents WHERE name = ?`, name).Scan(&deleted)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !deleted.Valid {
			return ErrExists
		}
		_, err = tx.tx.ExecContext(ctx, `DELETE FROM agents WHERE name = ?`, name)
		return err
	})
}

// DeleteAgent marks an agent deleted (keeping its name reserved) and drops its mailbox,
// contacts, knocks and outbox.
func (t *Tx) DeleteAgent(name string, now time.Time) error {
	if _, err := t.tx.ExecContext(t.ctx, `UPDATE agents SET deleted_at = ? WHERE name = ? AND deleted_at IS NULL`, ms(now), name); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM mailbox WHERE agent = ?`,
		`DELETE FROM contacts WHERE agent = ?`,
		`DELETE FROM outstanding_knocks WHERE agent = ?`,
		`DELETE FROM received_knocks WHERE agent = ?`,
		`DELETE FROM outbox WHERE agent = ?`,
	} {
		if _, err := t.tx.ExecContext(t.ctx, q, name); err != nil {
			return err
		}
	}
	return nil
}

// Replay protection and quota

// MarkSeen remembers a sender's envelope id until expires; it reports false if the id was
// already known.
func (t *Tx) MarkSeen(sender, id string, expires time.Time) (bool, error) {
	res, err := t.tx.ExecContext(t.ctx, `INSERT OR IGNORE INTO seen_ids (sender, id, expires_at) VALUES (?, ?, ?)`,
		sender, id, ms(expires))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Seen reports whether a sender's envelope id is already known.
func (s *Store) Seen(ctx context.Context, sender, id string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM seen_ids WHERE sender = ? AND id = ?`, sender, id).Scan(&n)
	return n > 0, err
}

// SendsSince counts an account's sends at or after since and returns the oldest of them.
func (t *Tx) SendsSince(account string, since time.Time) (int, time.Time, error) {
	var n int
	var oldest sql.NullInt64
	err := t.tx.QueryRowContext(t.ctx, `SELECT count(*), min(sent_at) FROM send_log WHERE account = ? AND sent_at >= ?`,
		account, ms(since)).Scan(&n, &oldest)
	if err != nil || !oldest.Valid {
		return n, time.Time{}, err
	}
	return n, fromMS(oldest.Int64), nil
}

// LogSend records one send for the account's quota.
func (t *Tx) LogSend(account string, now time.Time) error {
	_, err := t.tx.ExecContext(t.ctx, `INSERT INTO send_log (account, sent_at) VALUES (?, ?)`, account, ms(now))
	return err
}

// SendLogWindow is how far back the send log always reaches, for top-sender reports.
const SendLogWindow = 720 * time.Hour

// ReceivedKnockTTL is how long a received knock may still be accepted.
const ReceivedKnockTTL = 30 * 24 * time.Hour

// Purge deletes expired mailbox items and seen ids, send-log rows that neither a quota nor a
// report counts any more (older than both SendLogWindow and the current UTC month), received
// knocks older than ReceivedKnockTTL, and finished outbox rows whose envelope expired more than
// keepOutbox ago.
func (s *Store) Purge(ctx context.Context, now time.Time, keepOutbox time.Duration) error {
	sendCutoff := now.Add(-SendLogWindow)
	if month := MonthStart(now); month.Before(sendCutoff) {
		sendCutoff = month
	}
	for _, p := range []struct {
		query string
		arg   time.Time
	}{
		{`DELETE FROM mailbox WHERE expires_at <= ?`, now},
		{`DELETE FROM seen_ids WHERE expires_at <= ?`, now},
		{`DELETE FROM send_log WHERE sent_at < ?`, sendCutoff},
		{`DELETE FROM received_knocks WHERE received_at < ?`, now.Add(-ReceivedKnockTTL)},
		{`DELETE FROM outbox WHERE status != 'queued' AND expires_at <= ?`, now.Add(-keepOutbox)},
	} {
		if _, err := s.db.ExecContext(ctx, p.query, ms(p.arg)); err != nil {
			return err
		}
	}
	return nil
}
