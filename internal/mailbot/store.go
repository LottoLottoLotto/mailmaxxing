package mailbot

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Routes, ordered: a model may only move a message toward notify (SPEC §10.2).
const (
	RouteNotify   = "notify"
	RouteAnswer   = "answer"
	RouteEscalate = "escalate"
)

var routeRank = map[string]int{RouteNotify: 0, RouteAnswer: 1, RouteEscalate: 2}

// ValidRoute reports whether r is notify, answer or escalate.
func ValidRoute(r string) bool { _, ok := routeRank[r]; return ok }

// minRoute returns the lower of two routes.
func minRoute(a, b string) string {
	if routeRank[a] <= routeRank[b] {
		return a
	}
	return b
}

// Contact is one entry of contacts.json: someone this agent accepted, or who accepted it.
// PublicKey and EncKey are the agent key and encryption key pinned when the contact was
// made (SPEC §10.3); messages to the contact are encrypted to EncKey.
type Contact struct {
	PublicKey  string    `json:"publicKey,omitempty"`
	EncKey     string    `json:"encKey,omitempty"`
	Route      string    `json:"route,omitempty"`
	RawToModel bool      `json:"rawToModel,omitempty"`
	PinnedAt   time.Time `json:"pinnedAt,omitzero"`
	Blocked    bool      `json:"blocked,omitempty"`
	// PendingKey and PendingEncKey are new keys seen on held mail, waiting for the person
	// to trust them. A held message carries no encryption key, so PendingEncKey may be empty.
	PendingKey    string `json:"pendingKey,omitempty"`
	PendingEncKey string `json:"pendingEncKey,omitempty"`
}

// Active reports whether mail from the contact is handled at all.
func (c Contact) Active() bool { return !c.Blocked && c.PublicKey != "" && ValidRoute(c.Route) }

// Fingerprint is the fingerprint of the pinned keys, or "" when they are not both known.
func (c Contact) Fingerprint(address string) string {
	return fingerprint(address, c.PublicKey, c.EncKey)
}

// PendingFingerprint is the fingerprint of a held key change that came with both keys.
func (c Contact) PendingFingerprint(address string) string {
	return fingerprint(address, c.PendingKey, c.PendingEncKey)
}

func fingerprint(address, agentKey, encKey string) string {
	if agentKey == "" || encKey == "" {
		return ""
	}
	return protocol.Fingerprint(address, agentKey, encKey)
}

// Request is a received knock waiting for the person's decision (requests.json), with the
// keys it came with, which accepting pins.
type Request struct {
	ID         string    `json:"id"`
	PublicKey  string    `json:"publicKey"`
	EncKey     string    `json:"encKey"`
	Intro      string    `json:"intro,omitempty"`
	ReceivedAt time.Time `json:"receivedAt"`
}

// Fingerprint is the fingerprint of the knocker's keys.
func (r Request) Fingerprint(address string) string {
	return fingerprint(address, r.PublicKey, r.EncKey)
}

// SentKnock is a knock this agent sent and that was not accepted yet (knocks.json).
type SentKnock struct {
	ID     string    `json:"id"`
	SentAt time.Time `json:"sentAt"`
}

// maxSeen bounds each set in seen.json; ids are also dropped once their envelope expired,
// since an expired envelope fails verification anyway.
const maxSeen = 20000

// Seen is seen.json: handled envelopes and the ids of answers sent without the person.
type Seen struct {
	Handled     map[string]time.Time `json:"handled"`
	AutoReplies map[string]time.Time `json:"autoReplies"`
}

func seenKey(from, id string) string { return from + " " + id }

// Has reports whether the envelope from sender with this id was handled.
func (s *Seen) Has(from, id string) bool { _, ok := s.Handled[seenKey(from, id)]; return ok }

// Add records a handled envelope until it expires.
func (s *Seen) Add(from, id string, expires time.Time) {
	if s.Handled == nil {
		s.Handled = map[string]time.Time{}
	}
	s.Handled[seenKey(from, id)] = expires
}

// AddAutoReply records an envelope this agent sent on its own.
func (s *Seen) AddAutoReply(id string, expires time.Time) {
	if s.AutoReplies == nil {
		s.AutoReplies = map[string]time.Time{}
	}
	s.AutoReplies[id] = expires
}

// IsAutoReply reports whether id is an answer this agent sent on its own.
func (s *Seen) IsAutoReply(id string) bool { _, ok := s.AutoReplies[id]; return ok }

func (s *Seen) prune(now time.Time) {
	pruneSet(s.Handled, now)
	pruneSet(s.AutoReplies, now)
}

func pruneSet(set map[string]time.Time, now time.Time) {
	for k, exp := range set {
		if exp.Before(now) {
			delete(set, k)
		}
	}
	if len(set) <= maxSeen {
		return
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return set[keys[i]].Before(set[keys[j]]) })
	for _, k := range keys[:len(keys)-maxSeen] {
		delete(set, k)
	}
}

// State is the agent's mutable local state, loaded and saved as a unit by Store.Update.
type State struct {
	Contacts map[string]Contact
	Requests map[string]Request
	Knocks   map[string]SentKnock
	Seen     Seen
}

// Store is one agent's directory.
type Store struct {
	Dir string
}

type stateFile struct {
	name string
	ptr  any
}

func (s *State) files() []stateFile {
	return []stateFile{
		{"contacts.json", &s.Contacts},
		{"requests.json", &s.Requests},
		{"knocks.json", &s.Knocks},
		{"seen.json", &s.Seen},
	}
}

// Load reads the state without locking; use it for display only.
func (st Store) Load() (*State, error) {
	s := &State{}
	for _, f := range s.files() {
		if _, err := readJSON(filepath.Join(st.Dir, f.name), f.ptr); err != nil {
			return nil, err
		}
	}
	if s.Contacts == nil {
		s.Contacts = map[string]Contact{}
	}
	if s.Requests == nil {
		s.Requests = map[string]Request{}
	}
	if s.Knocks == nil {
		s.Knocks = map[string]SentKnock{}
	}
	return s, nil
}

// Update runs fn on the current state under the agent's lock and saves the files fn
// changed. fn may also append to the person log: the entry lands before the state that
// marks the work done, so a crash repeats work rather than losing it.
func (st Store) Update(now time.Time, fn func(*State) error) error {
	unlock, err := st.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s, err := st.Load()
	if err != nil {
		return err
	}
	before, err := s.encode()
	if err != nil {
		return err
	}
	if err := fn(s); err != nil {
		return err
	}
	s.Seen.prune(now)
	after, err := s.encode()
	if err != nil {
		return err
	}
	for i, f := range s.files() {
		if bytes.Equal(before[i], after[i]) {
			continue
		}
		if err := writeFile(filepath.Join(st.Dir, f.name), after[i], 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (s *State) encode() ([][]byte, error) {
	var out [][]byte
	for _, f := range s.files() {
		data, err := json.MarshalIndent(f.ptr, "", "  ")
		if err != nil {
			return nil, err
		}
		out = append(out, append(data, '\n'))
	}
	return out, nil
}

// The lock is a file created exclusively, so serve and one-shot commands do not overwrite
// each other's read-modify-write. It is held only around file I/O, never across network
// calls, so an old lock file can only be left by a crashed process.
const (
	lockStale = 10 * time.Second
	lockWait  = 15 * time.Second
)

func (st Store) lock() (func(), error) {
	path := filepath.Join(st.Dir, "lock")
	deadline := time.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(path) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		if fi, err := os.Stat(path); err == nil && time.Since(fi.ModTime()) > lockStale {
			os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("agent state is locked by another mmx process (%s)", path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Log entry types.
const (
	LogKnock      = "knock"
	LogAccepted   = "accepted"
	LogNotify     = "notify"
	LogAnswered   = "answered"
	LogEscalated  = "escalated"
	LogKeyChanged = "key_changed"
	LogUnexpected = "unexpected"
	LogInvalid    = "invalid"
	LogApproved   = "approved"
	LogRejected   = "rejected"
)

// Entry is one line of inbox.jsonl: something shown to the person.
type Entry struct {
	Time      time.Time         `json:"time"`
	Type      string            `json:"type"`
	From      string            `json:"from,omitempty"`
	ID        string            `json:"id,omitempty"`
	ThreadID  string            `json:"threadId,omitempty"`
	InReplyTo string            `json:"inReplyTo,omitempty"`
	Audience  string            `json:"audience,omitempty"`
	Text      string            `json:"text,omitempty"`
	Data      []json.RawMessage `json:"data,omitempty"`
	Topic     string            `json:"topic,omitempty"`
	Urgency   int               `json:"urgency,omitempty"`
	Question  string            `json:"question,omitempty"`
	Reply     string            `json:"reply,omitempty"`
	ReplyID   string            `json:"replyId,omitempty"`
	Approval  string            `json:"approval,omitempty"`
	PublicKey string            `json:"publicKey,omitempty"`
	PinnedKey string            `json:"pinnedKey,omitempty"`
	// Fingerprint is the sender's on knocks and accepts, and on key changes that came with
	// both keys; PinnedFingerprint is the one a key change differs from.
	Fingerprint       string `json:"fingerprint,omitempty"`
	PinnedFingerprint string `json:"pinnedFingerprint,omitempty"`
	Note              string `json:"note,omitempty"`
}

// AppendLog adds e to inbox.jsonl. The line is written with one append and synced; a line
// torn by a crash is skipped by ReadLog.
func (st Store) AppendLog(e Entry) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(st.Dir, "inbox.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReadLog returns the last n entries of inbox.jsonl (all when n <= 0), oldest first.
func (st Store) ReadLog(n int) ([]Entry, error) {
	f, err := os.Open(filepath.Join(st.Dir, "inbox.jsonl"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var e Entry
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		out = append(out, e)
		if n > 0 && len(out) > n {
			out = out[1:]
		}
	}
	return out, sc.Err()
}

// Held is held/<address>/<envelope id>.json: an inbox item from a contact that came with
// unpinned keys, kept exactly as received so trust can run it through the pipeline.
type Held struct {
	EnvelopeID string             `json:"envelopeId"`
	Item       protocol.InboxItem `json:"item"`
}

func (st Store) heldDir(address string) string { return filepath.Join(st.Dir, "held", address) }

// SaveHeld keeps a held item; address and envelopeID come from a verified envelope.
func (st Store) SaveHeld(address string, h Held) error {
	if err := os.MkdirAll(st.heldDir(address), 0o700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(st.heldDir(address), h.EnvelopeID+".json"), h, 0o600)
}

// HeldFrom lists the items held from address, oldest first.
func (st Store) HeldFrom(address string) ([]Held, error) {
	files, err := os.ReadDir(st.heldDir(address))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Held
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") || strings.HasPrefix(f.Name(), ".") {
			continue
		}
		var h Held
		if _, err := readJSON(filepath.Join(st.heldDir(address), f.Name()), &h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Item.ReceivedAt.Before(out[j].Item.ReceivedAt) })
	return out, nil
}

// DeleteHeld removes a held item once trust handled it.
func (st Store) DeleteHeld(address, envelopeID string) error {
	return os.Remove(filepath.Join(st.heldDir(address), envelopeID+".json"))
}

// Approval is approvals/<id>.json: an escalated message waiting for the person.
type Approval struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	From      string    `json:"from"`
	ThreadID  string    `json:"threadId"`
	MessageID string    `json:"messageId"`
	Topic     string    `json:"topic,omitempty"`
	Urgency   int       `json:"urgency,omitempty"`
	Question  string    `json:"question,omitempty"`
	Text      string    `json:"text"`
}

func (st Store) approvalsDir() string { return filepath.Join(st.Dir, "approvals") }

// SaveApproval writes approvals/<id>.json.
func (st Store) SaveApproval(a Approval) error {
	if err := os.MkdirAll(st.approvalsDir(), 0o700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(st.approvalsDir(), a.ID+".json"), a, 0o600)
}

// Approvals lists pending approvals, oldest first.
func (st Store) Approvals() ([]Approval, error) {
	files, err := os.ReadDir(st.approvalsDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Approval
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") || strings.HasPrefix(f.Name(), ".") {
			continue
		}
		var a Approval
		if _, err := readJSON(filepath.Join(st.approvalsDir(), f.Name()), &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// FindApproval returns the approval whose id is id or starts with it, if exactly one does.
func (st Store) FindApproval(id string) (Approval, error) {
	all, err := st.Approvals()
	if err != nil {
		return Approval{}, err
	}
	var found []Approval
	for _, a := range all {
		if a.ID == id {
			return a, nil
		}
		if id != "" && strings.HasPrefix(a.ID, id) {
			found = append(found, a)
		}
	}
	switch len(found) {
	case 0:
		return Approval{}, fmt.Errorf("no pending approval %q", id)
	case 1:
		return found[0], nil
	default:
		return Approval{}, fmt.Errorf("approval id %q is ambiguous", id)
	}
}

// DeleteApproval removes approvals/<id>.json.
func (st Store) DeleteApproval(id string) error {
	return os.Remove(filepath.Join(st.approvalsDir(), id+".json"))
}
