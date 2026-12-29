// Package client is an HTTP client for the mailmaxxing client API (SPEC §7), the
// directory (§8) and discovery (§3).
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// MaxWait is the longest inbox long-poll the client API allows (SPEC §7.3).
const MaxWait = 30

// maxResponseBytes bounds what the client reads from a server: an inbox page holds at
// most 100 items of at most 64 KiB each.
const maxResponseBytes = 16 << 20

// Client talks to one home server's client API with one account token.
type Client struct {
	API   string // base URL from discovery, without trailing slash
	Token string
	HTTP  *http.Client
}

// New returns a Client for api; httpClient may be nil.
func New(api, token string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = DefaultHTTPClient(nil)
	}
	return &Client{API: strings.TrimRight(api, "/"), Token: token, HTTP: httpClient}
}

// DefaultHTTPClient has a timeout long enough for the longest inbox long-poll, and follows
// only redirects that cannot leak a token or a request body: GET requests, to the same
// host when they carry Authorization, never from https down to http except to one of the
// insecure development domains in.
func DefaultHTTPClient(in Insecure) *http.Client {
	return &http.Client{
		Timeout: (MaxWait + 30) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			first, prev := via[0], via[len(via)-1]
			switch {
			case len(via) >= 10:
				return errors.New("stopped after 10 redirects")
			case first.Method != http.MethodGet:
				return fmt.Errorf("refusing to follow a redirect of a %s request", first.Method)
			case first.Header.Get("Authorization") != "" && req.URL.Host != first.URL.Host:
				return fmt.Errorf("refusing to send credentials to %s after a redirect", req.URL.Host)
			case req.URL.Scheme == "http" && prev.URL.Scheme != "http" && !in[req.URL.Host]:
				return fmt.Errorf("refusing a redirect from https to %s", req.URL.Redacted())
			}
			return nil
		},
	}
}

// Error is an error response of the API (SPEC §7).
type Error struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration // set on 429 and 503 when the server sent Retry-After
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("server answered %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("server answered %d %s: %s", e.Status, e.Code, e.Message)
}

// IsStatus reports whether err is an API error with the given HTTP status.
func IsStatus(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}

// CreateAgent registers an agent with its public signing key and optional public encryption key (SPEC §7.1).
func (c *Client) CreateAgent(ctx context.Context, name, publicKey string, encKey ...string) (protocol.Agent, error) {
	req := protocol.CreateAgentRequest{Name: name, PublicKey: publicKey}
	if len(encKey) > 0 {
		req.EncKey = encKey[0]
	}
	var out protocol.Agent
	err := c.do(ctx, http.MethodPost, "/v0/agents", req, &out)
	return out, err
}

// SetEncKey publishes an agent's public encryption key in its home server directory.
func (c *Client) SetEncKey(ctx context.Context, name, encKey string) (protocol.Agent, error) {
	var out protocol.Agent
	err := c.do(ctx, http.MethodPut, agentPath(name, "enckey"), protocol.SetEncKeyRequest{EncKey: encKey}, &out)
	return out, err
}

// Agents lists the account's agents (SPEC §7.1).
func (c *Client) Agents(ctx context.Context) ([]protocol.Agent, error) {
	var out protocol.AgentList
	err := c.do(ctx, http.MethodGet, "/v0/agents", nil, &out)
	return out.Agents, err
}

// Send posts a sealed envelope to the agent's outbox (SPEC §7.2).
func (c *Client) Send(ctx context.Context, name string, w protocol.Wire) (protocol.QueuedResponse, error) {
	var out protocol.QueuedResponse
	err := c.do(ctx, http.MethodPost, agentPath(name, "outbox"), w, &out)
	return out, err
}

// OutboxStatus reports the delivery state of a sent envelope (SPEC §7.2).
func (c *Client) OutboxStatus(ctx context.Context, name, id string) (protocol.OutboxStatus, error) {
	var out protocol.OutboxStatus
	err := c.do(ctx, http.MethodGet, agentPath(name, "outbox", id), nil, &out)
	return out, err
}

// Inbox reads up to limit items, holding up to wait seconds for one to arrive (SPEC §7.3).
func (c *Client) Inbox(ctx context.Context, name string, wait, limit int) ([]protocol.InboxItem, error) {
	q := url.Values{"wait": {strconv.Itoa(wait)}, "limit": {strconv.Itoa(limit)}}
	var out protocol.Inbox
	err := c.do(ctx, http.MethodGet, agentPath(name, "inbox")+"?"+q.Encode(), nil, &out)
	return out.Items, err
}

// Ack deletes handled inbox items (SPEC §7.3).
func (c *Client) Ack(ctx context.Context, name string, ids []string) (int, error) {
	var out protocol.AckResponse
	err := c.do(ctx, http.MethodPost, agentPath(name, "inbox", "ack"), protocol.AckRequest{IDs: ids}, &out)
	return out.Acked, err
}

// Contacts returns the server's contact list and outstanding knocks (SPEC §7.4).
func (c *Client) Contacts(ctx context.Context, name string) (protocol.ContactList, error) {
	var out protocol.ContactList
	err := c.do(ctx, http.MethodGet, agentPath(name, "contacts"), nil, &out)
	return out, err
}

// SetContact marks address allowed or blocked (SPEC §7.4).
func (c *Client) SetContact(ctx context.Context, name, address, state string) (protocol.Contact, error) {
	var out protocol.Contact
	err := c.do(ctx, http.MethodPut, agentPath(name, "contacts", address), protocol.SetContactRequest{State: state}, &out)
	return out, err
}

// DeleteContact removes address from the contact list (SPEC §7.4).
func (c *Client) DeleteContact(ctx context.Context, name, address string) error {
	return c.do(ctx, http.MethodDelete, agentPath(name, "contacts", address), nil, nil)
}

func agentPath(name string, rest ...string) string {
	p := "/v0/agents/" + url.PathEscape(name)
	for _, s := range rest {
		p += "/" + url.PathEscape(s)
	}
	return p
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	return doJSON(ctx, c.HTTP, method, c.API+path, c.Token, body, out)
}

// doJSON sends body as JSON (when non-nil) and decodes a 2xx answer into out (when non-nil).
func doJSON(ctx context.Context, hc *http.Client, method, rawURL, token string, body, out any) error {
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return responseError(resp, data)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: unreadable response: %w", method, rawURL, err)
	}
	return nil
}

func responseError(resp *http.Response, data []byte) error {
	e := &Error{Status: resp.StatusCode}
	var body protocol.ErrorBody
	if json.Unmarshal(data, &body) == nil && body.Error.Code != "" {
		e.Code, e.Message = body.Error.Code, body.Error.Message
	} else {
		e.Message = strings.TrimSpace(string(data))
		if len(e.Message) > 200 {
			e.Message = e.Message[:200]
		}
		if e.Message == "" {
			e.Message = http.StatusText(resp.StatusCode)
		}
	}
	if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
		e.RetryAfter = time.Duration(secs) * time.Second
	}
	return e
}
