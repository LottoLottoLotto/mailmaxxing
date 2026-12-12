// Package clienttest is an in-memory stand-in for a mailmaxxing home server, for testing
// clients. It implements discovery, the client API and the directory for one domain, checks
// sent envelopes by the 0.2 rules (signature, freshness, encKey on knocks and accepts,
// encrypted content on messages), and delivers mail between its own agents without consent
// rules. It records every request body, so tests can show what a server gets to see.
package clienttest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Server is the fake home server. Its domain is the listener's host:port.
type Server struct {
	*httptest.Server
	Domain string
	Token  string

	// OnAck, when set, runs before an ack is applied; tests use it to inspect the
	// client's state at the moment it acknowledges.
	OnAck func(agent string, ids []string)

	mu       sync.Mutex
	agents   map[string]protocol.Agent
	inbox    map[string][]protocol.InboxItem
	sent     []protocol.Wire
	acked    []string
	contacts map[string]map[string]string
	bodies   []string
}

// New starts a fake server that accepts token.
func New(token string) *Server {
	s := &Server{
		Token:    token,
		agents:   map[string]protocol.Agent{},
		inbox:    map[string][]protocol.InboxItem{},
		contacts: map[string]map[string]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.WellKnownPath, s.discovery)
	mux.HandleFunc("GET /v0/directory/{name}", s.directory)
	mux.HandleFunc("POST /v0/agents", s.auth(s.createAgent))
	mux.HandleFunc("GET /v0/agents", s.auth(s.listAgents))
	mux.HandleFunc("POST /v0/agents/{name}/outbox", s.auth(s.outbox))
	mux.HandleFunc("GET /v0/agents/{name}/outbox/{id}", s.auth(s.outboxStatus))
	mux.HandleFunc("GET /v0/agents/{name}/inbox", s.auth(s.readInbox))
	mux.HandleFunc("POST /v0/agents/{name}/inbox/ack", s.auth(s.ack))
	mux.HandleFunc("GET /v0/agents/{name}/contacts", s.auth(s.listContacts))
	mux.HandleFunc("PUT /v0/agents/{name}/contacts/{address}", s.auth(s.setContact))
	mux.HandleFunc("DELETE /v0/agents/{name}/contacts/{address}", s.auth(s.deleteContact))
	s.Server = httptest.NewServer(s.record(mux))
	s.Domain = strings.TrimPrefix(s.URL, "http://")
	return s
}

// record keeps each request body before the handler reads it.
func (s *Server) record(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		s.mu.Lock()
		s.bodies = append(s.bodies, string(body))
		s.mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

// Bodies returns every request body the server received, oldest first.
func (s *Server) Bodies() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.bodies...)
}

// Address returns name@domain on this server.
func (s *Server) Address(name string) string { return name + "@" + s.Domain }

// AddAgent registers an agent directly, as if another account created it.
func (s *Server) AddAgent(name, publicKey string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agents[name] = protocol.Agent{Name: name, Address: s.Address(name), PublicKey: publicKey, CreatedAt: time.Now().UTC()}
}

// Deliver puts a wire envelope into an agent's inbox as coming from sender with key.
func (s *Server) Deliver(name string, w protocol.Wire, sender, key string) protocol.InboxItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deliverLocked(name, w, sender, key)
}

func (s *Server) deliverLocked(name string, w protocol.Wire, sender, key string) protocol.InboxItem {
	item := protocol.InboxItem{
		ID: protocol.NewUUID(), Envelope: w.Envelope, Signature: w.Signature,
		From: protocol.Sender{Address: sender, PublicKey: key}, ReceivedAt: time.Now().UTC(),
	}
	s.inbox[name] = append(s.inbox[name], item)
	return item
}

// Sent returns every envelope posted to an outbox, oldest first.
func (s *Server) Sent() []protocol.Wire {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]protocol.Wire(nil), s.sent...)
}

// Acked returns every acknowledged item id.
func (s *Server) Acked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.acked...)
}

// Pending returns the items still in an agent's inbox.
func (s *Server) Pending(name string) []protocol.InboxItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]protocol.InboxItem(nil), s.inbox[name]...)
}

// ContactState returns the server-side contact state agent has for address.
func (s *Server) ContactState(name, address string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.contacts[name][address]
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, protocol.ErrorBody{Error: protocol.ErrorDetail{Code: code, Message: msg}})
}

func (s *Server) auth(h func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+s.Token {
			writeError(w, http.StatusUnauthorized, "unauthorized", "bad token")
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if name := r.PathValue("name"); name != "" {
			if _, ok := s.agents[name]; !ok {
				writeError(w, http.StatusNotFound, "not_found", "no such agent")
				return
			}
		}
		h(w, r)
	}
}

func (s *Server) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, protocol.Discovery{Protocol: protocol.Version, API: s.URL, ServerKeys: []protocol.ServerKey{}})
}

func (s *Server) directory(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[r.PathValue("name")]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "no such agent")
		return
	}
	writeJSON(w, http.StatusOK, protocol.DirectoryEntry{Address: a.Address, PublicKey: a.PublicKey, CreatedAt: a.CreatedAt})
}

func (s *Server) createAgent(w http.ResponseWriter, r *http.Request) {
	var req protocol.CreateAgentRequest
	if json.NewDecoder(r.Body).Decode(&req) != nil || !protocol.ValidName(req.Name) {
		writeError(w, http.StatusBadRequest, "invalid", "bad request")
		return
	}
	if _, err := protocol.DecodePublicKey(req.PublicKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	if _, ok := s.agents[req.Name]; ok {
		writeError(w, http.StatusConflict, "name_taken", "name taken")
		return
	}
	a := protocol.Agent{Name: req.Name, Address: s.Address(req.Name), PublicKey: req.PublicKey, CreatedAt: time.Now().UTC()}
	s.agents[req.Name] = a
	writeJSON(w, http.StatusCreated, a)
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	list := protocol.AgentList{Agents: []protocol.Agent{}}
	for _, a := range s.agents {
		list.Agents = append(list.Agents, a)
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) outbox(w http.ResponseWriter, r *http.Request) {
	sender := s.agents[r.PathValue("name")]
	var wire protocol.Wire
	if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	key, _ := protocol.DecodePublicKey(sender.PublicKey)
	env, err := wire.Open(key, time.Now())
	if err == nil && env.From != sender.Address {
		err = errEnvelopeFrom
	}
	if err == nil {
		err = env.CheckFresh(time.Now())
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_envelope", err.Error())
		return
	}
	s.sent = append(s.sent, wire)
	if to, _ := protocol.ParseAddress(env.To); to.Domain == s.Domain {
		if _, ok := s.agents[to.Name]; ok {
			s.deliverLocked(to.Name, wire, sender.Address, sender.PublicKey)
		}
	}
	if env.Kind == protocol.KindKnock {
		s.setContactLocked(sender.Name, env.To, protocol.ContactAllowed)
	}
	writeJSON(w, http.StatusAccepted, protocol.QueuedResponse{ID: env.ID, Status: protocol.StatusQueued})
}

var errEnvelopeFrom = errors.New("from is not this agent")

func (s *Server) outboxStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	for _, wire := range s.sent {
		env, err := wire.Parse()
		if err == nil && env.ID == id && env.From == s.Address(r.PathValue("name")) {
			writeJSON(w, http.StatusOK, protocol.OutboxStatus{
				ID: id, To: env.To, Kind: env.Kind, Status: protocol.StatusDelivered, Attempts: 1, UpdatedAt: time.Now().UTC(),
			})
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "no such envelope")
}

func (s *Server) readInbox(w http.ResponseWriter, r *http.Request) {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 || limit > 100 {
		limit = 50
	}
	items := s.inbox[r.PathValue("name")]
	if len(items) > limit {
		items = items[:limit]
	}
	writeJSON(w, http.StatusOK, protocol.Inbox{Items: append([]protocol.InboxItem{}, items...)})
}

func (s *Server) ack(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req protocol.AckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	if s.OnAck != nil {
		s.OnAck(name, req.IDs)
	}
	drop := map[string]bool{}
	for _, id := range req.IDs {
		drop[id] = true
	}
	var keep []protocol.InboxItem
	n := 0
	for _, it := range s.inbox[name] {
		if drop[it.ID] {
			n++
			continue
		}
		keep = append(keep, it)
	}
	s.inbox[name] = keep
	s.acked = append(s.acked, req.IDs...)
	writeJSON(w, http.StatusOK, protocol.AckResponse{Acked: n})
}

func (s *Server) listContacts(w http.ResponseWriter, r *http.Request) {
	list := protocol.ContactList{Contacts: []protocol.Contact{}, OutstandingKnocks: []protocol.OutstandingKnock{}}
	for addr, state := range s.contacts[r.PathValue("name")] {
		list.Contacts = append(list.Contacts, protocol.Contact{Address: addr, State: state, UpdatedAt: time.Now().UTC()})
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) setContact(w http.ResponseWriter, r *http.Request) {
	var req protocol.SetContactRequest
	if json.NewDecoder(r.Body).Decode(&req) != nil || (req.State != protocol.ContactAllowed && req.State != protocol.ContactBlocked) {
		writeError(w, http.StatusBadRequest, "invalid", "state must be allowed or blocked")
		return
	}
	addr := r.PathValue("address")
	s.setContactLocked(r.PathValue("name"), addr, req.State)
	writeJSON(w, http.StatusOK, protocol.Contact{Address: addr, State: req.State, UpdatedAt: time.Now().UTC()})
}

func (s *Server) setContactLocked(name, addr, state string) {
	if s.contacts[name] == nil {
		s.contacts[name] = map[string]string{}
	}
	s.contacts[name][addr] = state
}

func (s *Server) deleteContact(w http.ResponseWriter, r *http.Request) {
	delete(s.contacts[r.PathValue("name")], r.PathValue("address"))
	w.WriteHeader(http.StatusNoContent)
}
