package protocol

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Limits from SPEC §5 and §9.
const (
	MaxEnvelopeBytes = 65536
	// MaxContactEnvelopeBytes caps knocks and accepts, which carry the fixed fields, an
	// encryption key, and (on knocks) an optional encrypted intro note.
	MaxContactEnvelopeBytes = 6144
	// MaxKnockNoteRunes bounds the plaintext length of an optional encrypted intro note on a knock.
	MaxKnockNoteRunes = 280
	MaxFederationBody       = 76000
	MaxLifetime             = 7 * 24 * time.Hour
	MaxClientClockSkew      = 10 * time.Minute
	MaxFederationSkew       = 5 * time.Minute
	maxParts                = 32
	maxMessageIDLength      = 128
	KindKnock               = "knock"
	KindAccept              = "accept"
	KindMessage             = "message"
	AudienceAgent           = "agent"
	AudiencePerson          = "person"
	RoleUser                = "user"
	RoleAgent               = "agent"
	envelopeVersion         = 1
)

// Member names of the envelope and of decrypted content (SPEC §5.1, §5.2, §5.4).
var (
	envelopeMembers = []string{"v", "id", "kind", "from", "to", "createdAt", "expiresAt", "encKey", "content", "note"}
	knockMembers    = []string{"v", "id", "kind", "from", "to", "createdAt", "expiresAt", "encKey", "note"}
	acceptMembers   = []string{"v", "id", "kind", "from", "to", "createdAt", "expiresAt", "encKey"}
	contentMembers  = []string{"threadId", "inReplyTo", "audience", "message"}
)

// checkMembers reads the member names of a top-level JSON object and refuses duplicates and
// names that match a known member only when case is ignored. Go's decoder would accept both
// (last value wins, case-insensitive match), so without this the same signed bytes could
// name different senders to different parsers (SPEC §5.1). With strict set, every member
// must be one of known. It returns the names present.
func checkMembers(raw []byte, known []string, strict bool) (map[string]bool, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name := tok.(string)
		if seen[name] {
			return nil, fmt.Errorf("member %q appears twice", name)
		}
		seen[name] = true
		isKnown := false
		for _, k := range known {
			if name == k {
				isKnown = true
			} else if strings.EqualFold(name, k) {
				return nil, fmt.Errorf("member %q differs from %q only in case", name, k)
			}
		}
		if strict && !isKnown {
			return nil, fmt.Errorf("member %q is not allowed here", name)
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, err
		}
	}
	return seen, nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidUUID reports whether s is a lowercase UUID.
func ValidUUID(s string) bool { return uuidRe.MatchString(s) }

// Part is one A2A Part: exactly one of Text or Data (SPEC §5.4).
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

// Message is the A2A Message subset of SPEC §5.4.
type Message struct {
	Role      string         `json:"role"`
	MessageID string         `json:"messageId"`
	Parts     []Part         `json:"parts"`
	ContextID string         `json:"contextId,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// Content is what a message envelope carries, encrypted to the recipient (SPEC §5.4). Servers
// never see it.
type Content struct {
	ThreadID  string   `json:"threadId"`
	InReplyTo string   `json:"inReplyTo,omitempty"`
	Audience  string   `json:"audience"`
	Message   *Message `json:"message"`
}

// Text joins the message's text parts with blank lines.
func (c Content) Text() string {
	if c.Message == nil {
		return ""
	}
	var buf bytes.Buffer
	for _, p := range c.Message.Parts {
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

// Envelope is the signed envelope of SPEC §5.2. Everything in it is visible to the servers
// that carry it; a message's content travels encrypted in Content.
type Envelope struct {
	V         int       `json:"v"`
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	// EncKey is the sender's encryption public key, on knocks and accepts (SPEC §5.4).
	EncKey string `json:"encKey,omitempty"`
	// Content is the encrypted Content of a message (SPEC §5.4).
	Content string `json:"content,omitempty"`
	// Note is an optional X-Wing HPKE encrypted intro note on a knock (human-only; never given to models).
	Note string `json:"note,omitempty"`

	// present records which kind-specific fields appeared in the parsed JSON, so a knock
	// carrying `"content": ""` is still refused.
	present map[string]bool
}

// Wire is the transmitted form of an envelope (SPEC §5.1).
// PQSignature is an optional FIPS 204 ML-DSA-65 signature over Envelope for hybrid PQ authentication.
type Wire struct {
	Envelope    string `json:"envelope"`
	Signature   string `json:"signature"`
	PQSignature string `json:"pqSignature,omitempty"`
}

// Seal serializes env and signs the bytes with the sender's key. A message must already
// carry its encrypted content (Envelope.Encrypt).
func Seal(env Envelope, key ed25519.PrivateKey) (Wire, error) {
	env.V = envelopeVersion
	env.CreatedAt = env.CreatedAt.UTC()
	env.ExpiresAt = env.ExpiresAt.UTC()
	env.present = nil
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
	present, err := checkMembers([]byte(w.Envelope), envelopeMembers, false)
	if err != nil {
		return Envelope{}, fmt.Errorf("envelope: %w", err)
	}
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader([]byte(w.Envelope)))
	if err := dec.Decode(&env); err != nil {
		return Envelope{}, fmt.Errorf("envelope is not valid JSON: %w", err)
	}
	if dec.More() {
		return Envelope{}, errors.New("envelope has trailing data")
	}
	env.present = present
	if env.Kind == KindKnock || env.Kind == KindAccept {
		if len(w.Envelope) > MaxContactEnvelopeBytes {
			return Envelope{}, fmt.Errorf("a %s exceeds %d bytes", env.Kind, MaxContactEnvelopeBytes)
		}
		allowed := acceptMembers
		if env.Kind == KindKnock {
			allowed = knockMembers
		}
		if _, err := checkMembers([]byte(w.Envelope), allowed, true); err != nil {
			return Envelope{}, fmt.Errorf("%s: %w", env.Kind, err)
		}
	}
	if err := env.checkStructure(); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// CheckWindow is the receiving server's clock check (SPEC §5.3): an envelope may not claim to
// be created in the future or to live past now plus the maximum lifetime, so remote senders
// cannot make the server remember its id indefinitely.
func (e Envelope) CheckWindow(now time.Time) error {
	if e.CreatedAt.After(now.Add(MaxFederationSkew)) {
		return fmt.Errorf("createdAt is more than %s in the future", MaxFederationSkew)
	}
	if e.ExpiresAt.After(now.Add(MaxLifetime + MaxFederationSkew)) {
		return fmt.Errorf("expiresAt is more than %s in the future", MaxLifetime)
	}
	return nil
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

func (e Envelope) has(field string, set bool) bool { return set || e.present[field] }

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
	case KindKnock:
		if e.has("content", e.Content != "") {
			return fmt.Errorf("a %s carries no content", e.Kind)
		}
		if e.has("note", e.Note != "") {
			if _, err := b64.DecodeString(e.Note); err != nil || e.Note == "" {
				return errors.New("knock note must be base64url ciphertext")
			}
		}
		if _, err := DecodeEncryptionPublicKey(e.EncKey); err != nil {
			return fmt.Errorf("a %s needs the sender's encKey: %w", e.Kind, err)
		}
	case KindAccept:
		if e.has("content", e.Content != "") {
			return fmt.Errorf("a %s carries no content", e.Kind)
		}
		if e.has("note", e.Note != "") {
			return errors.New("an accept carries no note")
		}
		if _, err := DecodeEncryptionPublicKey(e.EncKey); err != nil {
			return fmt.Errorf("a %s needs the sender's encKey: %w", e.Kind, err)
		}
	case KindMessage:
		if e.has("encKey", e.EncKey != "") {
			return errors.New("a message carries no encKey")
		}
		if e.has("note", e.Note != "") {
			return errors.New("a message carries no note")
		}
		if _, err := b64.DecodeString(e.Content); err != nil || e.Content == "" {
			return errors.New("a message needs content: base64url of its encrypted content")
		}
	default:
		return errors.New("kind must be knock, accept or message")
	}
	return nil
}

// check applies the rules of SPEC §5.4 to decrypted content.
func (c Content) check() error {
	if !ValidUUID(c.ThreadID) {
		return errors.New("threadId must be a lowercase UUID")
	}
	if c.InReplyTo != "" && !ValidUUID(c.InReplyTo) {
		return errors.New("inReplyTo must be a lowercase UUID when present")
	}
	if c.Audience != AudienceAgent && c.Audience != AudiencePerson {
		return errors.New("audience must be agent or person")
	}
	m := c.Message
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
