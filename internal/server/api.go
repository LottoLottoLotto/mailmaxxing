package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Client API (SPEC §7) and directory (§8).

const (
	maxSmallBody = 16 << 10
	// A client may escape an envelope more heavily than the federation body we send, so the
	// outbox accepts more than protocol.MaxFederationBody and checks the re-encoded size.
	maxOutboxBody    = 1 << 20
	maxAckIDs        = 1000
	maxInboxWait     = 30
	defaultInboxSize = 50
	maxInboxSize     = 100
)

type accountHandler func(w http.ResponseWriter, r *http.Request, acct store.Account)

type agentHandler func(w http.ResponseWriter, r *http.Request, acct store.Account, agent store.Agent)

func (s *Server) withAccount(h accountHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		token = strings.TrimSpace(token)
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
			writeError(w, errorf(http.StatusUnauthorized, "unauthorized", "Missing bearer token"))
			return
		}
		acct, err := s.store.Authenticate(r.Context(), token, currentTime())
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, errorf(http.StatusUnauthorized, "unauthorized", "Unknown token"))
			return
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if acct.Suspended {
			writeError(w, errorf(http.StatusForbidden, "account_suspended", "This account is suspended; contact the server's operator"))
			return
		}
		h(w, r, acct)
	}
}

// withAgent resolves {name} to a live agent of the token's account; any other name is 404.
func (s *Server) withAgent(h agentHandler) http.HandlerFunc {
	return s.withAccount(func(w http.ResponseWriter, r *http.Request, acct store.Account) {
		agent, err := s.store.Agent(r.Context(), strings.ToLower(r.PathValue("name")))
		if errors.Is(err, store.ErrNotFound) || err == nil && agent.Account != acct.Name {
			writeError(w, errorf(http.StatusNotFound, "not_found", "No such agent"))
			return
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		h(w, r, acct, agent)
	})
}

func (s *Server) address(name string) string { return name + "@" + s.domain }

func (s *Server) agentJSON(a store.Agent) protocol.Agent {
	return protocol.Agent{Name: a.Name, Address: s.address(a.Name), PublicKey: a.PublicKey, EncKey: a.EncKey, CreatedAt: a.CreatedAt}
}

// Agents (§7.1)

func (s *Server) createAgent(w http.ResponseWriter, r *http.Request, acct store.Account) {
	var req protocol.CreateAgentRequest
	if err := readJSON(w, r, maxSmallBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	name := strings.ToLower(req.Name)
	if !protocol.ValidName(name) {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request",
			"name must be 1 to 64 lowercase letters, digits and inner hyphens"))
		return
	}
	if _, err := protocol.DecodePublicKey(req.PublicKey); err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "publicKey: %v", err))
		return
	}
	if req.EncKey != "" {
		if _, err := protocol.DecodeEncryptionPublicKey(req.EncKey); err != nil {
			writeError(w, errorf(http.StatusBadRequest, "invalid_request", "encKey: %v", err))
			return
		}
	}
	if s.reserved[name] {
		writeError(w, errorf(http.StatusForbidden, "name_reserved", "The name %s is reserved on this server", name))
		return
	}
	if err := s.checkExternalName(r.Context(), name, acct.Name); err != nil {
		s.fail(w, r, err)
		return
	}
	now := currentTime()
	agent := store.Agent{Name: name, Account: acct.Name, PublicKey: req.PublicKey, EncKey: req.EncKey, CreatedAt: now}
	err := s.store.Update(r.Context(), func(tx *store.Tx) error {
		n, err := tx.CountAgents(acct.Name)
		if err != nil {
			return err
		}
		if n >= acct.MaxAgents {
			return errorf(http.StatusForbidden, "agent_limit", "This account may have at most %d agents", acct.MaxAgents)
		}
		// Deleting and recreating agents would otherwise give an account unlimited fresh names.
		budget := max(s.limits.MinAgentCreations, s.limits.AgentCreationsPerMaxAgent*acct.MaxAgents)
		created, oldest, err := tx.AgentCreationsSince(acct.Name, now.Add(-AgentCreationWindow))
		if err != nil {
			return err
		}
		if created >= budget {
			return rateLimited(oldest.Add(AgentCreationWindow).Sub(now), "agent_creation_limit",
				"This account may create %d agents per 30 days", budget)
		}
		if err := tx.CreateAgent(agent); errors.Is(err, store.ErrExists) {
			return errorf(http.StatusConflict, "name_taken", "The name %s is taken", name)
		} else if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.agentJSON(agent))
}

func (s *Server) checkExternalName(ctx context.Context, name, account string) error {
	if s.nameCheckURL == "" {
		return nil
	}
	u, err := url.Parse(s.nameCheckURL)
	if err != nil {
		s.log.Warn("name check url parse failed", "err", err)
		return errorf(http.StatusServiceUnavailable, "name_check_unavailable", "Could not verify whether %s is available; try again shortly", name)
	}
	q := u.Query()
	q.Set("name", name)
	q.Set("account", account)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return errorf(http.StatusServiceUnavailable, "name_check_unavailable", "Could not verify whether %s is available; try again shortly", name)
	}
	if s.nameCheckSecret != "" {
		req.Header.Set("Authorization", "Bearer "+s.nameCheckSecret)
	}
	resp, err := s.nameCheckClient.Do(req)
	if err != nil {
		s.log.Warn("name check request failed", "name", name, "account", account, "err", err)
		return errorf(http.StatusServiceUnavailable, "name_check_unavailable", "Could not verify whether %s is available; try again shortly", name)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.log.Warn("name check non-200", "name", name, "account", account, "status", resp.StatusCode)
		return errorf(http.StatusServiceUnavailable, "name_check_unavailable", "Could not verify whether %s is available; try again shortly", name)
	}
	var result struct {
		Allowed bool   `json:"allowed"`
		Message string `json:"message"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxSmallBody)).Decode(&result); err != nil {
		s.log.Warn("name check bad json", "name", name, "account", account, "err", err)
		return errorf(http.StatusServiceUnavailable, "name_check_unavailable", "Could not verify whether %s is available; try again shortly", name)
	}
	if !result.Allowed {
		msg := strings.TrimSpace(result.Message)
		if msg == "" {
			msg = "The name " + name + " is reserved for another user"
		}
		return errorf(http.StatusForbidden, "name_reserved", "%s", msg)
	}
	return nil
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request, acct store.Account) {
	agents, err := s.store.Agents(r.Context(), acct.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list := protocol.AgentList{Agents: []protocol.Agent{}}
	for _, a := range agents {
		list.Agents = append(list.Agents, s.agentJSON(a))
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) setAgentEncKey(w http.ResponseWriter, r *http.Request, _ store.Account, agent store.Agent) {
	var req protocol.SetEncKeyRequest
	if err := readJSON(w, r, maxSmallBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := protocol.DecodeEncryptionPublicKey(req.EncKey); err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "encKey: %v", err))
		return
	}
	if err := s.store.Update(r.Context(), func(tx *store.Tx) error {
		return tx.SetAgentEncKey(agent.Name, req.EncKey)
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	agent.EncKey = req.EncKey
	writeJSON(w, http.StatusOK, s.agentJSON(agent))
}

func (s *Server) deleteAgent(w http.ResponseWriter, r *http.Request, _ store.Account, agent store.Agent) {
	err := s.store.Update(r.Context(), func(tx *store.Tx) error { return tx.DeleteAgent(agent.Name, currentTime()) })
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.inbox.notify(agent.Name)
	w.WriteHeader(http.StatusNoContent)
}

// Sending (§7.2)

func (s *Server) postOutbox(w http.ResponseWriter, r *http.Request, acct store.Account, agent store.Agent) {
	body, err := readBody(w, r, maxOutboxBody)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var wire protocol.Wire
	if err := json.Unmarshal(body, &wire); err != nil || wire.Envelope == "" || wire.Signature == "" {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", `Body must be {"envelope": string, "signature": string}`))
		return
	}
	if len(wire.Envelope) > protocol.MaxEnvelopeBytes {
		writeError(w, errorf(http.StatusRequestEntityTooLarge, "too_large", "The envelope exceeds %d bytes", protocol.MaxEnvelopeBytes))
		return
	}
	key, err := protocol.DecodePublicKey(agent.PublicKey)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := currentTime()
	env, err := wire.Open(key, now)
	if err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_envelope", "%v", err))
		return
	}
	if env.From != s.address(agent.Name) {
		writeError(w, errorf(http.StatusForbidden, "wrong_sender", "from must be %s", s.address(agent.Name)))
		return
	}
	if err := env.CheckFresh(now); err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_envelope", "%v", err))
		return
	}
	if err := env.CheckWindow(now); err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_envelope", "%v", err))
		return
	}
	if to := env.ToAddress().Domain; to != s.domain {
		if err := s.resolver.checkPeerDomain(to); err != nil {
			writeError(w, errorf(http.StatusBadRequest, "invalid_recipient", "%v", err))
			return
		}
		if blocked, err := s.store.DomainBlocked(r.Context(), to); err != nil {
			s.fail(w, r, err)
			return
		} else if blocked {
			writeError(w, errorf(http.StatusForbidden, "domain_blocked", "This server does not exchange mail with %s", to))
			return
		}
	}
	fedBody, err := federationBody(wire)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(fedBody) > protocol.MaxFederationBody {
		writeError(w, errorf(http.StatusRequestEntityTooLarge, "too_large",
			"The envelope needs %d bytes as a federation body; the limit is %d", len(fedBody), protocol.MaxFederationBody))
		return
	}
	if err := s.send(r.Context(), acct, agent, wire, env, now); err != nil {
		s.fail(w, r, err)
		return
	}
	s.kickDelivery()
	writeJSON(w, http.StatusAccepted, protocol.QueuedResponse{ID: env.ID, Status: protocol.StatusQueued})
}

func (s *Server) getOutbox(w http.ResponseWriter, r *http.Request, _ store.Account, agent store.Agent) {
	d, err := s.store.Delivery(r.Context(), agent.Name, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, errorf(http.StatusNotFound, "not_found", "No such envelope in this agent's outbox"))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.OutboxStatus{
		ID: d.ID, To: d.To, Kind: d.Kind, Status: d.Status, Attempts: d.Attempts, LastError: d.LastError, UpdatedAt: d.UpdatedAt,
	})
}

// Inbox (§7.3)

func (s *Server) getInbox(w http.ResponseWriter, r *http.Request, _ store.Account, agent store.Agent) {
	wait, err := queryInt(r, "wait", 0, 0, maxInboxWait)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	limit, err := queryInt(r, "limit", defaultInboxSize, 1, maxInboxSize)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	timeout := time.NewTimer(time.Duration(wait) * time.Second)
	defer timeout.Stop()
	for {
		arrived := s.inbox.wait(agent.Name)
		items, err := s.store.Inbox(r.Context(), agent.Name, limit, currentTime())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if len(items) > 0 || wait == 0 {
			writeJSON(w, http.StatusOK, protocol.Inbox{Items: items})
			return
		}
		select {
		case <-arrived:
			continue
		case <-r.Context().Done():
			return
		case <-timeout.C:
		case <-s.stopping:
		}
		writeJSON(w, http.StatusOK, protocol.Inbox{Items: items})
		return
	}
}

func queryInt(r *http.Request, name string, def, lo, hi int) (int, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < lo || v > hi {
		return 0, errorf(http.StatusBadRequest, "invalid_request", "%s must be an integer from %d to %d", name, lo, hi)
	}
	return v, nil
}

func (s *Server) ackInbox(w http.ResponseWriter, r *http.Request, _ store.Account, agent store.Agent) {
	var req protocol.AckRequest
	if err := readJSON(w, r, maxOutboxBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if len(req.IDs) > maxAckIDs {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "At most %d ids per ack", maxAckIDs))
		return
	}
	n, err := s.store.Ack(r.Context(), agent.Name, req.IDs)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.AckResponse{Acked: n})
}

// Contacts (§7.4)

func (s *Server) getContacts(w http.ResponseWriter, r *http.Request, _ store.Account, agent store.Agent) {
	list, err := s.store.Contacts(r.Context(), agent.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) contactAddress(r *http.Request, agent store.Agent) (string, error) {
	addr, err := protocol.ParseAddress(r.PathValue("address"))
	if err != nil {
		return "", errorf(http.StatusBadRequest, "invalid_request", "address: %v", err)
	}
	if addr.String() == s.address(agent.Name) {
		return "", errorf(http.StatusBadRequest, "invalid_request", "An agent is not its own contact")
	}
	return addr.String(), nil
}

func (s *Server) putContact(w http.ResponseWriter, r *http.Request, _ store.Account, agent store.Agent) {
	address, err := s.contactAddress(r, agent)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req protocol.SetContactRequest
	if err := readJSON(w, r, maxSmallBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.State != protocol.ContactAllowed && req.State != protocol.ContactBlocked {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "state must be allowed or blocked"))
		return
	}
	var contact protocol.Contact
	err = s.store.Update(r.Context(), func(tx *store.Tx) error {
		var err error
		if contact, err = tx.SetContact(agent.Name, address, req.State, currentTime()); err != nil {
			return err
		}
		if req.State == protocol.ContactBlocked {
			// SPEC §6: blocking drops undelivered mail from the address.
			return tx.DropFrom(agent.Name, address)
		}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, contact)
}

func (s *Server) deleteContact(w http.ResponseWriter, r *http.Request, _ store.Account, agent store.Agent) {
	address, err := s.contactAddress(r, agent)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.store.Update(r.Context(), func(tx *store.Tx) error { return tx.DeleteContact(agent.Name, address) }); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Directory (§8)

func (s *Server) directory(w http.ResponseWriter, r *http.Request) {
	if ok, wait := s.directoryByIP.allow(s.clientIP(r), time.Now()); !ok {
		writeError(w, rateLimited(wait, "rate_limited", "Too many directory lookups"))
		return
	}
	name := strings.ToLower(r.PathValue("name"))
	agent, err := s.store.Agent(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, errorf(http.StatusNotFound, "not_found", "No such agent"))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.DirectoryEntry{Address: s.address(agent.Name), PublicKey: agent.PublicKey, EncKey: agent.EncKey, CreatedAt: agent.CreatedAt})
}
