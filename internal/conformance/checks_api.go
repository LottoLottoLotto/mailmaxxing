package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// SPEC §3: discovery.
var discoveryChecks = []check{
	{id: "3-discovery-document", title: "Discovery answers 200 with protocol, api and serverKeys of 32-byte Ed25519 keys", run: func(c *C) error {
		resp, err := c.s.request(c.ctx, http.MethodGet, c.s.discoveryURL(), nil, nil)
		if err != nil {
			return err
		}
		if err := resp.want(http.StatusOK); err != nil {
			return err
		}
		var doc struct {
			Protocol   *string `json:"protocol"`
			API        *string `json:"api"`
			ServerKeys []struct {
				KID       string `json:"kid"`
				PublicKey string `json:"publicKey"`
			} `json:"serverKeys"`
		}
		if err := resp.decode(&doc); err != nil {
			return err
		}
		if doc.Protocol == nil || doc.API == nil {
			return fmt.Errorf("discovery document %s lacks protocol or api", snippet(resp.body))
		}
		if len(doc.ServerKeys) == 0 {
			return fmt.Errorf("discovery document %s lists no serverKeys", snippet(resp.body))
		}
		for _, k := range doc.ServerKeys {
			if k.KID == "" {
				return fmt.Errorf("a server key has no kid: %s", snippet(resp.body))
			}
			if _, err := protocol.DecodePublicKey(k.PublicKey); err != nil {
				return fmt.Errorf("server key %q: %v", k.KID, err)
			}
		}
		return nil
	}},
	{id: "3-protocol-version", title: "Discovery names protocol " + protocol.Version, run: func(c *C) error {
		var doc protocol.Discovery
		if err := c.discovery(&doc); err != nil {
			return err
		}
		if doc.Protocol != protocol.Version {
			return fmt.Errorf("protocol is %q, want %q", doc.Protocol, protocol.Version)
		}
		return nil
	}},
	{id: "3-api-url", title: "api is an absolute HTTPS URL without trailing slash, query or fragment", run: func(c *C) error {
		var doc protocol.Discovery
		if err := c.discovery(&doc); err != nil {
			return err
		}
		return c.s.checkAPI(doc.API)
	}},
}

func (c *C) discovery(doc *protocol.Discovery) error {
	resp, err := c.s.request(c.ctx, http.MethodGet, c.s.discoveryURL(), nil, nil)
	if err != nil {
		return err
	}
	if err := resp.want(http.StatusOK); err != nil {
		return err
	}
	return resp.decode(doc)
}

// SPEC §7: rules for every client API call.
var clientChecks = []check{
	{id: "7-auth-required", title: "The client API answers 401 with the error shape to a missing or unknown token", run: func(c *C) error {
		for _, token := range []string{"", "conformance-unknown-token-" + protocol.NewUUID()} {
			resp, err := c.call(token, http.MethodGet, "/agents", nil)
			if err != nil {
				return err
			}
			if err := resp.wantError(http.StatusUnauthorized); err != nil {
				return err
			}
		}
		return nil
	}},
	{id: "7-unknown-agent-404", title: "A name the account does not have answers 404 with the error shape", run: func(c *C) error {
		name := randomName()
		for _, req := range [][2]string{
			{http.MethodGet, "/agents/" + name + "/inbox"},
			{http.MethodGet, "/agents/" + name + "/contacts"},
			{http.MethodDelete, "/agents/" + name},
		} {
			resp, err := c.call(c.s.token(0), req[0], req[1], nil)
			if err != nil {
				return err
			}
			if err := resp.wantError(http.StatusNotFound); err != nil {
				return err
			}
		}
		return nil
	}},
	{id: "7-foreign-agent-404", title: "Another account's agent answers 404 to every endpoint", needs: needToken2, run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		other := c.s.token(1)
		knock := newDraft(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain)).seal(a.sign)
		for _, req := range []struct {
			method, path string
			body         any
		}{
			{http.MethodGet, a.path("/inbox"), nil},
			{http.MethodPost, a.path("/inbox/ack"), protocol.AckRequest{IDs: []string{}}},
			{http.MethodPost, a.path("/outbox"), knock},
			{http.MethodGet, a.path("/outbox/" + protocol.NewUUID()), nil},
			{http.MethodGet, a.path("/contacts"), nil},
			{http.MethodPut, a.path("/contacts/someone@example.com"), protocol.SetContactRequest{State: protocol.ContactAllowed}},
			{http.MethodDelete, a.path("/contacts/someone@example.com"), nil},
			{http.MethodDelete, a.path(""), nil},
		} {
			resp, err := c.call(other, req.method, req.path, req.body)
			if err != nil {
				return err
			}
			if err := resp.wantError(http.StatusNotFound); err != nil {
				return err
			}
		}
		return nil
	}},
}

// SPEC §7.1: agents.
var agentChecks = []check{
	{id: "7.1-create-agent", title: "Creating an agent answers 201 with name, address, publicKey and createdAt", run: func(c *C) error {
		id := newIdentity(c.s.cfg.Domain)
		resp, err := c.call(c.s.token(0), http.MethodPost, "/agents", protocol.CreateAgentRequest{Name: id.name, PublicKey: id.pub})
		if err != nil {
			return err
		}
		if resp.status == http.StatusCreated {
			c.onCleanupAgent(c.s.token(0), id.name)
		}
		if err := resp.want(http.StatusCreated); err != nil {
			return err
		}
		return checkAgentJSON(resp.body, id)
	}},
	{id: "7.1-list-agents", title: "Listing agents includes a created agent", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		resp, err := c.call(a.token, http.MethodGet, "/agents", nil)
		if err != nil {
			return err
		}
		if err := resp.want(http.StatusOK); err != nil {
			return err
		}
		var list struct {
			Agents []json.RawMessage `json:"agents"`
		}
		if err := resp.decode(&list); err != nil {
			return err
		}
		for _, raw := range list.Agents {
			var ag protocol.Agent
			if json.Unmarshal(raw, &ag) == nil && ag.Name == a.name {
				return checkAgentJSON(raw, a.identity)
			}
		}
		return fmt.Errorf("agent %s missing from %s", a.name, snippet(resp.body))
	}},
	{id: "7.1-name-taken", title: "Creating an existing name answers 409 name_taken", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		// The second account has room for an agent even when accounts may have only one.
		resp, err := c.call(c.s.secondToken(), http.MethodPost, "/agents", protocol.CreateAgentRequest{Name: a.name, PublicKey: newIdentity(c.s.cfg.Domain).pub})
		if err != nil {
			return err
		}
		return wantCode(resp, http.StatusConflict, "name_taken")
	}},
	{id: "7.1-invalid-agent", title: "Invalid names and public keys answer 400", run: func(c *C) error {
		key := newIdentity(c.s.cfg.Domain).pub
		for _, req := range []protocol.CreateAgentRequest{
			{Name: "-conformance", PublicKey: key},
			{Name: "conformance-", PublicKey: key},
			{Name: "conformance_agent", PublicKey: key},
			{Name: "conformance+tag", PublicKey: key},
			{Name: strings.Repeat("c", 65), PublicKey: key},
			{Name: "", PublicKey: key},
			{Name: randomName(), PublicKey: "not-a-key"},
			{Name: randomName(), PublicKey: key[:20]},
		} {
			resp, err := c.call(c.s.token(0), http.MethodPost, "/agents", req)
			if err != nil {
				return err
			}
			if resp.status == http.StatusCreated {
				c.onCleanupAgent(c.s.token(0), strings.ToLower(req.Name))
			}
			if err := resp.wantError(http.StatusBadRequest); err != nil {
				return fmt.Errorf("name %q, publicKey %q: %w", req.Name, req.PublicKey, err)
			}
		}
		return nil
	}},
	{id: "7.1-delete-agent", title: "Deleting answers 204; the agent leaves the list and the directory", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		resp, err := c.call(a.token, http.MethodDelete, a.path(""), nil)
		if err != nil {
			return err
		}
		if err := resp.want(http.StatusNoContent); err != nil {
			return err
		}
		if resp, err = c.call(a.token, http.MethodGet, "/agents", nil); err != nil {
			return err
		}
		var list protocol.AgentList
		if err := resp.decode(&list); err != nil {
			return err
		}
		for _, ag := range list.Agents {
			if ag.Name == a.name {
				return fmt.Errorf("deleted agent %s is still listed", a.name)
			}
		}
		if resp, err = c.call("", http.MethodGet, "/directory/"+a.name, nil); err != nil {
			return err
		}
		if err := resp.want(http.StatusNotFound); err != nil {
			return fmt.Errorf("directory of a deleted agent: %w", err)
		}
		if resp, err = c.call(a.token, http.MethodDelete, a.path(""), nil); err != nil {
			return err
		}
		return resp.wantError(http.StatusNotFound)
	}},
	{id: "7.1-deleted-name-reserved", title: "A deleted agent's name stays reserved: creating it again answers 409 name_taken", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		resp, err := c.call(a.token, http.MethodDelete, a.path(""), nil)
		if err != nil {
			return err
		}
		if err := resp.want(http.StatusNoContent); err != nil {
			return err
		}
		if resp, err = c.call(a.token, http.MethodPost, "/agents", protocol.CreateAgentRequest{Name: a.name, PublicKey: newIdentity(c.s.cfg.Domain).pub}); err != nil {
			return err
		}
		return wantCode(resp, http.StatusConflict, "name_taken")
	}},
	{id: "11-reserved-names", should: true, title: "Role names such as support cannot be registered (SHOULD; 403 or 409)", run: func(c *C) error {
		var failed []string
		for _, name := range []string{"support", "security"} {
			resp, err := c.call(c.s.token(0), http.MethodPost, "/agents", protocol.CreateAgentRequest{Name: name, PublicKey: newIdentity(c.s.cfg.Domain).pub})
			if err != nil {
				return err
			}
			switch resp.status {
			case http.StatusCreated:
				c.onCleanupAgent(c.s.token(0), name)
			case http.StatusTooManyRequests:
				return setupError{fmt.Errorf("creating %s: %w", name, resp.want(http.StatusForbidden, http.StatusConflict))}
			}
			if err := resp.wantError(http.StatusForbidden, http.StatusConflict); err != nil {
				failed = append(failed, err.Error())
			}
		}
		if len(failed) > 0 {
			return errors.New(strings.Join(failed, "\n"))
		}
		return nil
	}},
}

// onCleanupAgent deletes an agent a check created by hand.
func (c *C) onCleanupAgent(token, name string) {
	c.onCleanup(func(ctx context.Context) {
		c.s.request(ctx, http.MethodDelete, c.s.api+"/v0/agents/"+name, http.Header{"Authorization": {"Bearer " + token}}, nil)
	})
}

// checkAgentJSON checks an Agent object (SPEC §7.1) against the identity it was created with.
func checkAgentJSON(raw []byte, id *identity) error {
	var ag protocol.Agent
	if err := json.Unmarshal(raw, &ag); err != nil {
		return fmt.Errorf("agent %s: %v", snippet(raw), err)
	}
	if ag.Name != id.name || ag.Address != id.addr || ag.PublicKey != id.pub || ag.CreatedAt.IsZero() {
		return fmt.Errorf("agent is %s, want name %s, address %s, the publicKey sent and a createdAt", snippet(raw), id.name, id.addr)
	}
	return nil
}

// wantCode requires a refusal with status and error code.
func wantCode(resp *response, status int, code string) error {
	if err := resp.wantError(status); err != nil {
		return err
	}
	if got := resp.errorCode(); got != code {
		return fmt.Errorf("%s answered %d with code %q, want %q", resp.what, status, got, code)
	}
	return nil
}

// SPEC §8: directory.
var directoryChecks = []check{
	{id: "8-directory-entry", title: "The directory answers address, publicKey and createdAt without authentication", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		resp, err := c.call("", http.MethodGet, "/directory/"+a.name, nil)
		if err != nil {
			return err
		}
		if err := resp.want(http.StatusOK); err != nil {
			return err
		}
		var e protocol.DirectoryEntry
		if err := resp.decode(&e); err != nil {
			return err
		}
		if e.Address != a.addr || e.PublicKey != a.pub || e.CreatedAt.IsZero() {
			return fmt.Errorf("directory entry %s, want address %s, its key and createdAt", snippet(resp.body), a.addr)
		}
		return nil
	}},
	{id: "8-directory-unknown-404", title: "The directory answers 404 for an unknown agent", run: func(c *C) error {
		resp, err := c.call("", http.MethodGet, "/directory/"+randomName(), nil)
		if err != nil {
			return err
		}
		return resp.want(http.StatusNotFound)
	}},
}
