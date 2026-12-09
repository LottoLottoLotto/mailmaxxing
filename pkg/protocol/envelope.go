package protocol

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Limits from SPEC §5 and §9.
const (
	MaxEnvelopeBytes      = 65536
	MaxFederationBody     = 70000
	MaxLifetime           = 7 * 24 * time.Hour
	MaxClientClockSkew    = 10 * time.Minute
	MaxFederationSkew     = 5 * time.Minute
	maxParts              = 32
	maxMessageIDLength    = 128
	KindKnock             = "knock"
	KindAccept            = "accept"
	KindMessage           = "message"
	AudienceAgent         = "agent"
	AudiencePerson        = "person"
	RoleUser              = "user"
	RoleAgent             = "agent"
	envelopeVersion       = 1
	contentFieldsForKnock = "threadId, inReplyTo, audience, message"
)

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidUUID reports whether s is a lowercase UUID.
func ValidUUID(s string) bool { return uuidRe.MatchString(s) }

// Part is one A2A Part: exactly one of Text or Data (SPEC §5.2).
type Part struct {
	Text      *string         `json:"text,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	MediaType string          `json:"mediaType,omitempty"`
	Metadata  map[string]any  `json:"metadata,omitempty"`
}

// TextPart returns a text Part.
func TextPart(text string) Part { return Part{Text: &text} }

// UnmarshalJSON keeps `"data": null` as present (a JSON null is a value).
func (p *Part) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*p = Part{}
	if v, ok := raw["text"]; ok {
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return errors.New("part text must be a string")
		}
		p.Text = &s
	}
	if v, ok := raw["data"]; ok {
		p.Data = append(json.RawMessage(nil), v...)
	}
	if v, ok := raw["mediaType"]; ok {
		if err := json.Unmarshal(v, &p.MediaType); err != nil {
			return errors.New("part mediaType must be a string")
		}
	}
	if v, ok := raw["metadata"]; ok {
		if err := json.Unmarshal(v, &p.Metadata); err != nil || p.Metadata == nil {
			return errors.New("part metadata must be an object")
		}
	}
	return nil
}

// Message is the A2A Message subset of SPEC §5.2.
type Message struct {
	Role      string         `json:"role"`
	MessageID string         `json:"messageId"`
	Parts     []Part         `json:"parts"`
	ContextID string         `json:"contextId,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// Envelope is the signed content of SPEC §5.2.
type Envelope struct {
	V         int       `json:"v"`
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	ThreadID  string    `json:"threadId,omitempty"`
	InReplyTo string    `json:"inReplyTo,omitempty"`
	Audience  string    `json:"audience,omitempty"`
	Message   *Message  `json:"message,omitempty"`

	// present records which content fields appeared in the parsed JSON, so a knock
	// carrying `"message": null` or `"threadId": ""` is still refused.
	present map[string]bool
}

// Text joins the message's text parts with blank lines; "" for knocks and accepts.
func (e Envelope) Text() string {
	if e.Message == nil {
		return ""
	}
	var buf bytes.Buffer
	for _, p := range e.Message.Parts {
		if p.Text == nil {
			continue
		}
		if buf.Len() > 0 {
			buf.WriteString("\n\n")
		}
		buf.WriteString(*p.Text)
	}
	return buf.String()
}

// Wire is the transmitted form of an envelope (SPEC §5.1).
type Wire struct {
	Envelope  string `json:"envelope"`
	Signature string `json:"signature"`
}

// Seal serializes env and signs the bytes with the sender's key.
func Seal(env Envelope, key ed25519.PrivateKey) (Wire, error) {
	env.V = envelopeVersion
	env.CreatedAt = env.CreatedAt.UTC()
	env.ExpiresAt = env.ExpiresAt.UTC()
	if err := env.checkStructure(); err != nil {
		return Wire{}, err
	}
	data, err := json.Marshal(env)
	if err != nil {
		return Wire{}, err
	}
	if len(data) > MaxEnvelopeBytes {
		return Wire{}, fmt.Errorf("envelope is %d bytes; the limit is %d", len(data), MaxEnvelopeBytes)
	}
	return Wire{Envelope: string(data), Signature: EncodeSignature(ed25519.Sign(key, data))}, nil
}

// Parse reads and structurally checks the envelope without verifying the signature; use
// it to learn the sender before looking up its key, then call Verify.
func (w Wire) Parse() (Envelope, error) {
	if len(w.Envelope) > MaxEnvelopeBytes {
		return Envelope{}, fmt.Errorf("envelope exceeds %d bytes", MaxEnvelopeBytes)
	}
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader([]byte(w.Envelope)))
	if err := dec.Decode(&env); err != nil {
		return Envelope{}, fmt.Errorf("envelope is not valid JSON: %w", err)
	}
	if dec.More() {
		return Envelope{}, errors.New("envelope has trailing data")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(w.Envelope), &fields); err != nil {
		return Envelope{}, fmt.Errorf("envelope is not a JSON object: %w", err)
	}
	env.present = map[string]bool{}
	for _, f := range []string{"threadId", "inReplyTo", "audience", "message"} {
		_, env.present[f] = fields[f]
	}
	if err := env.checkStructure(); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// Verify checks the signature over the exact envelope bytes.
func (w Wire) Verify(key ed25519.PublicKey) error {
	sig, err := DecodeSignature(w.Signature)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, []byte(w.Envelope), sig) {
		return errors.New("envelope signature does not verify")
	}
	return nil
}

// Open verifies the signature, then parses and checks the envelope against now (SPEC §5.3,
// except id reuse, which the caller tracks).
func (w Wire) Open(key ed25519.PublicKey, now time.Time) (Envelope, error) {
	if err := w.Verify(key); err != nil {
		return Envelope{}, err
	}
	env, err := w.Parse()
	if err != nil {
		return Envelope{}, err
	}
	if !now.Before(env.ExpiresAt) {
		return Envelope{}, errors.New("envelope has expired")
	}
	return env, nil
}

// CheckFresh is the home server's extra rule for envelopes from its own clients.
func (e Envelope) CheckFresh(now time.Time) error {
	if d := now.Sub(e.CreatedAt); d > MaxClientClockSkew || d < -MaxClientClockSkew {
		return fmt.Errorf("createdAt is more than %s from the server's clock", MaxClientClockSkew)
	}
	return nil
}

// FromAddress and ToAddress return the parsed addresses of a checked envelope.
func (e Envelope) FromAddress() Address { a, _ := ParseAddress(e.From); return a }
func (e Envelope) ToAddress() Address   { a, _ := ParseAddress(e.To); return a }

func (e Envelope) checkStructure() error {
	if e.V != envelopeVersion {
		return fmt.Errorf("v must be %d", envelopeVersion)
	}
	if !ValidUUID(e.ID) {
		return errors.New("id must be a lowercase UUID")
	}
	from, err := ParseAddress(e.From)
	if err != nil || from.String() != e.From {
		return errors.New("from must be a lowercase name@domain address")
	}
	to, err := ParseAddress(e.To)
	if err != nil || to.String() != e.To {
		return errors.New("to must be a lowercase name@domain address")
	}
	if e.From == e.To {
		return errors.New("from and to must differ")
	}
	if e.CreatedAt.IsZero() || e.ExpiresAt.IsZero() {
		return errors.New("createdAt and expiresAt are required")
	}
	if !e.ExpiresAt.After(e.CreatedAt) || e.ExpiresAt.Sub(e.CreatedAt) > MaxLifetime {
		return fmt.Errorf("expiresAt must be after createdAt and at most %s later", MaxLifetime)
	}
	switch e.Kind {
	case KindKnock, KindAccept:
		has := e.ThreadID != "" || e.InReplyTo != "" || e.Audience != "" || e.Message != nil
		for _, present := range e.present {
			has = has || present
		}
		if has {
			return fmt.Errorf("a %s carries no content: %s must be absent", e.Kind, contentFieldsForKnock)
		}
	case KindMessage:
		return e.checkMessage()
	default:
		return errors.New("kind must be knock, accept or message")
	}
	return nil
}

func (e Envelope) checkMessage() error {
	if !ValidUUID(e.ThreadID) {
		return errors.New("threadId must be a lowercase UUID")
	}
	if e.present["inReplyTo"] && e.InReplyTo == "" || e.InReplyTo != "" && !ValidUUID(e.InReplyTo) {
		return errors.New("inReplyTo must be a lowercase UUID when present")
	}
	if e.Audience != AudienceAgent && e.Audience != AudiencePerson {
		return errors.New("audience must be agent or person")
	}
	m := e.Message
	if m == nil {
		return errors.New("message is required")
	}
	if m.Role != RoleUser && m.Role != RoleAgent {
		return errors.New("message.role must be user or agent")
	}
	if m.MessageID == "" || len(m.MessageID) > maxMessageIDLength {
		return fmt.Errorf("message.messageId must be 1 to %d characters", maxMessageIDLength)
	}
	if len(m.Parts) == 0 || len(m.Parts) > maxParts {
		return fmt.Errorf("message.parts must hold 1 to %d parts", maxParts)
	}
	for i, p := range m.Parts {
		if (p.Text != nil) == (p.Data != nil) {
			return fmt.Errorf("message.parts[%d] must have exactly one of text or data", i)
		}
		if p.Data != nil && !json.Valid(p.Data) {
			return fmt.Errorf("message.parts[%d].data is not valid JSON", i)
		}
	}
	return nil
}
