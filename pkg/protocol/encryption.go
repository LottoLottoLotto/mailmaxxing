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
)

// The one HPKE suite of SPEC §5.4 (RFC 9180, base mode): X-Wing (ML-KEM-768 + X25519, from
// draft-ietf-hpke-pq), HKDF-SHA256 and ChaCha20-Poly1305. The KEM is hybrid so mail stored
// today stays confidential against a future quantum computer as long as either half holds.
var (
	contentKEM  = hpke.MLKEM768X25519()
	contentKDF  = hpke.HKDFSHA256()
	contentAEAD = hpke.ChaCha20Poly1305()
)

const contentLabel = "mailmaxxing/0.2 content"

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
