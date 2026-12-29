package protocol

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// The one HPKE suite of SPEC §5.4 (RFC 9180, base mode): X-Wing (ML-KEM-768 + X25519, from
// draft-ietf-hpke-pq), HKDF-SHA256 and ChaCha20-Poly1305. The KEM is hybrid so mail stored
// today stays confidential against a future quantum computer as long as either half holds.
var (
	contentKEM  = hpke.MLKEM768X25519()
	contentKDF  = hpke.HKDFSHA256()
	contentAEAD = hpke.ChaCha20Poly1305()
)

const (
	contentLabel   = "mailmaxxing/0.2 content"
	knockNoteLabel = "mailmaxxing/0.2 knock-note"
)

// NewEncryptionKey generates an agent's encryption key pair.
func NewEncryptionKey() (hpke.PrivateKey, error) { return contentKEM.GenerateKey() }

// EncodeEncryptionPublicKey writes an encryption public key as unpadded base64url.
func EncodeEncryptionPublicKey(pub hpke.PublicKey) string { return b64.EncodeToString(pub.Bytes()) }

// DecodeEncryptionPublicKey reads a key written by EncodeEncryptionPublicKey.
func DecodeEncryptionPublicKey(s string) (hpke.PublicKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil || len(raw) == 0 {
		return nil, errors.New("encryption key must be base64url")
	}
	pub, err := contentKEM.NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("not an X-Wing public key: %w", err)
	}
	return pub, nil
}

// EncodeEncryptionPrivateKey writes a private key (its 32-byte seed) as unpadded base64url.
func EncodeEncryptionPrivateKey(k hpke.PrivateKey) (string, error) {
	raw, err := k.Bytes()
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(raw), nil
}

// DecodeEncryptionPrivateKey reads a key written by EncodeEncryptionPrivateKey.
func DecodeEncryptionPrivateKey(s string) (hpke.PrivateKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil {
		return nil, errors.New("encryption private key must be base64url")
	}
	return contentKEM.NewPrivateKey(raw)
}

// contentInfo binds the ciphertext to this envelope: it cannot be moved into another one.
func contentInfo(e *Envelope) []byte {
	return []byte(contentLabel + "\n" + e.ID + "\n" + e.From + "\n" + e.To)
}

// Encrypt checks c, encrypts it to the recipient's encryption key and stores it in
// e.Content. Set e.ID, e.From and e.To first: the ciphertext is bound to them.
func (e *Envelope) Encrypt(c Content, recipient hpke.PublicKey) error {
	if err := c.check(); err != nil {
		return err
	}
	plain, err := json.Marshal(c)
	if err != nil {
		return err
	}
	ct, err := hpke.Seal(recipient, contentKDF, contentAEAD, contentInfo(e), plain)
	if err != nil {
		return err
	}
	e.Content = b64.EncodeToString(ct)
	return nil
}

// Decrypt opens a message's content with the recipient's encryption key and checks it.
func (e Envelope) Decrypt(k hpke.PrivateKey) (Content, error) {
	if e.Kind != KindMessage {
		return Content{}, errors.New("only messages carry content")
	}
	ct, err := b64.DecodeString(e.Content)
	if err != nil {
		return Content{}, errors.New("content is not base64url")
	}
	plain, err := hpke.Open(k, contentKDF, contentAEAD, contentInfo(&e), ct)
	if err != nil {
		return Content{}, errors.New("content does not decrypt with this agent's key")
	}
	if _, err := checkMembers(plain, contentMembers, false); err != nil {
		return Content{}, fmt.Errorf("decrypted content: %w", err)
	}
	var c Content
	dec := json.NewDecoder(bytes.NewReader(plain))
	if err := dec.Decode(&c); err != nil {
		return Content{}, fmt.Errorf("decrypted content is not valid JSON: %w", err)
	}
	if dec.More() {
		return Content{}, errors.New("decrypted content has trailing data")
	}
	if err := c.check(); err != nil {
		return Content{}, err
	}
	return c, nil
}

func knockNoteInfo(e *Envelope) []byte {
	return []byte(knockNoteLabel + "\n" + e.ID + "\n" + e.From + "\n" + e.To)
}

// EncryptKnockNote encrypts a short intro note to the recipient's public encryption key and
// stores the ciphertext in e.Note. Set e.ID, e.From and e.To first.
func (e *Envelope) EncryptKnockNote(note string, recipient hpke.PublicKey) error {
	if e.Kind != KindKnock {
		return errors.New("only knocks carry a knock note")
	}
	note = strings.TrimSpace(note)
	if note == "" {
		return errors.New("knock note must not be empty")
	}
	if !utf8.ValidString(note) {
		return errors.New("knock note must be valid UTF-8")
	}
	if utf8.RuneCountInString(note) > MaxKnockNoteRunes {
		return fmt.Errorf("knock note must be at most %d characters", MaxKnockNoteRunes)
	}
	ct, err := hpke.Seal(recipient, contentKDF, contentAEAD, knockNoteInfo(e), []byte(note))
	if err != nil {
		return err
	}
	e.Note = b64.EncodeToString(ct)
	return nil
}

// DecryptKnockNote opens a knock's optional encrypted intro note with the recipient's private key.
// Returns ("", nil) when the knock carries no note.
func (e Envelope) DecryptKnockNote(k hpke.PrivateKey) (string, error) {
	if e.Kind != KindKnock {
		return "", errors.New("only knocks carry a knock note")
	}
	if e.Note == "" {
		return "", nil
	}
	ct, err := b64.DecodeString(e.Note)
	if err != nil {
		return "", errors.New("knock note is not base64url")
	}
	plain, err := hpke.Open(k, contentKDF, contentAEAD, knockNoteInfo(&e), ct)
	if err != nil {
		return "", errors.New("knock note does not decrypt with this agent's key")
	}
	note := strings.TrimSpace(string(plain))
	if note == "" || !utf8.ValidString(note) || utf8.RuneCountInString(note) > MaxKnockNoteRunes {
		return "", errors.New("knock note failed validation")
	}
	return note, nil
}

// Fingerprint is the short form of an agent's keys that people compare out of band (SPEC §10.3).
func Fingerprint(address, agentKey, encKey string) string {
	sum := sha256.Sum256([]byte("mailmaxxing/0.2 fingerprint\n" + address + "\n" + agentKey + "\n" + encKey))
	h := hex.EncodeToString(sum[:16])
	groups := make([]string, 0, 8)
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return strings.Join(groups, " ")
}
