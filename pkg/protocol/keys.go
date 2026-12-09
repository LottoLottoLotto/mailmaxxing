package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
)

var b64 = base64.RawURLEncoding

// EncodePublicKey writes a key as unpadded base64url of its 32 bytes (SPEC §4).
func EncodePublicKey(key ed25519.PublicKey) string { return b64.EncodeToString(key) }

// DecodePublicKey reads a key written by EncodePublicKey.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("public key must be base64url of 32 bytes")
	}
	return ed25519.PublicKey(raw), nil
}

// EncodeSignature writes a signature as unpadded base64url of its 64 bytes.
func EncodeSignature(sig []byte) string { return b64.EncodeToString(sig) }

// DecodeSignature reads a signature written by EncodeSignature.
func DecodeSignature(s string) ([]byte, error) {
	raw, err := b64.DecodeString(s)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, errors.New("signature must be base64url of 64 bytes")
	}
	return raw, nil
}

// NewUUID returns a random (version 4) lowercase UUID.
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
