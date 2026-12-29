package protocol

import "time"

// JSON shapes of the client API (SPEC §7) and directory (§8), shared by servers and clients.

// Agent is one agent as the client API returns it.
type Agent struct {
	Name      string    `json:"name"`
	Address   string    `json:"address"`
	PublicKey string    `json:"publicKey"`
	EncKey    string    `json:"encKey,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// CreateAgentRequest is the body of POST /v0/agents.
type CreateAgentRequest struct {
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
	EncKey    string `json:"encKey,omitempty"`
}

// SetEncKeyRequest is the body of PUT /v0/agents/{name}/enckey.
type SetEncKeyRequest struct {
	EncKey string `json:"encKey"`
}

// AgentList is the body of GET /v0/agents.
type AgentList struct {
	Agents []Agent `json:"agents"`
}

// QueuedResponse answers POST …/outbox and federation deliveries.
type QueuedResponse struct {
	ID     string `json:"id,omitempty"`
	Status string `json:"status"`
}

// Outbox statuses.
const (
	StatusQueued    = "queued"
	StatusDelivered = "delivered"
	StatusFailed    = "failed"
)

// OutboxStatus is the body of GET …/outbox/{id}.
type OutboxStatus struct {
	ID        string    `json:"id"`
	To        string    `json:"to"`
	Kind      string    `json:"kind"`
	Status    string    `json:"status"`
	Attempts  int       `json:"attempts"`
	LastError string    `json:"lastError,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Sender is the verified sender of an inbox item.
type Sender struct {
	Address   string `json:"address"`
	PublicKey string `json:"publicKey"`
}

// InboxItem is one received envelope.
type InboxItem struct {
	ID         string    `json:"id"`
	Envelope   string    `json:"envelope"`
	Signature  string    `json:"signature"`
	From       Sender    `json:"from"`
	ReceivedAt time.Time `json:"receivedAt"`
}

// Wire returns the item's envelope in wire form.
func (i InboxItem) Wire() Wire { return Wire{Envelope: i.Envelope, Signature: i.Signature} }

// Inbox is the body of GET …/inbox.
type Inbox struct {
	Items []InboxItem `json:"items"`
}

// AckRequest is the body of POST …/inbox/ack.
type AckRequest struct {
	IDs []string `json:"ids"`
}

// AckResponse answers POST …/inbox/ack.
type AckResponse struct {
	Acked int `json:"acked"`
}

// Contact states.
const (
	ContactAllowed = "allowed"
	ContactBlocked = "blocked"
)

// Contact is one entry of an agent's contact list.
type Contact struct {
	Address   string    `json:"address"`
	State     string    `json:"state"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// OutstandingKnock is a knock the agent sent that has not been accepted.
type OutstandingKnock struct {
	To        string    `json:"to"`
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
}

// ContactList is the body of GET …/contacts.
type ContactList struct {
	Contacts          []Contact          `json:"contacts"`
	OutstandingKnocks []OutstandingKnock `json:"outstandingKnocks"`
}

// SetContactRequest is the body of PUT …/contacts/{address}.
type SetContactRequest struct {
	State string `json:"state"`
}

// DirectoryEntry is the body of GET /v0/directory/{name}.
type DirectoryEntry struct {
	Address   string    `json:"address"`
	PublicKey string    `json:"publicKey"`
	EncKey    string    `json:"encKey,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// ErrorBody is every error response.
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is the code and message of an error.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
