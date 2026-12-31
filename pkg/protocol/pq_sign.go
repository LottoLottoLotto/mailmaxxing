package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// FIPS 204 ML-DSA-65 sizes and domain-separation context for hybrid PQ signing.
// Used alongside Ed25519 (which the Dec 2026 NSA/NIST PQC advisory flags for accelerated
// transition) so envelopes remain unforgeable against both classical and quantum adversaries.
const (
	MLDSA65PublicKeySize  = mldsa65.PublicKeySize  // 1952 bytes
	MLDSA65PrivateKeySize = mldsa65.PrivateKeySize // 4032 bytes
	MLDSA65SignatureSize  = mldsa65.SignatureSize  // 3309 bytes
	pqEnvelopeContext     = "mailmaxxing/0.3 envelope"
)

// NewPQSigningKey generates an ML-DSA-65 (FIPS 204) signing key pair.
func NewPQSigningKey() (*mldsa65.PublicKey, *mldsa65.PrivateKey, error) {
	return mldsa65.GenerateKey(rand.Reader)
}

// EncodePQPublicKey writes an ML-DSA-65 public key as unpadded base64url.
func EncodePQPublicKey(pub *mldsa65.PublicKey) string {
	var buf [mldsa65.PublicKeySize]byte
	pub.Pack(&buf)
	return b64.EncodeToString(buf[:])
}

// DecodePQPublicKey parses a base64url-encoded ML-DSA-65 public key.
func DecodePQPublicKey(s string) (*mldsa65.PublicKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil || len(raw) != mldsa65.PublicKeySize {
		return nil, fmt.Errorf("pq public key must be base64url of %d bytes", mldsa65.PublicKeySize)
	}
	var pub mldsa65.PublicKey
	pub.Unpack((*[mldsa65.PublicKeySize]byte)(raw))
	return &pub, nil
}

// EncodePQPrivateKey writes an ML-DSA-65 private key as unpadded base64url.
func EncodePQPrivateKey(priv *mldsa65.PrivateKey) string {
	var buf [mldsa65.PrivateKeySize]byte
	priv.Pack(&buf)
	return b64.EncodeToString(buf[:])
}

// DecodePQPrivateKey parses a base64url-encoded ML-DSA-65 private key.
func DecodePQPrivateKey(s string) (*mldsa65.PrivateKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil || len(raw) != mldsa65.PrivateKeySize {
		return nil, fmt.Errorf("pq private key must be base64url of %d bytes", mldsa65.PrivateKeySize)
	}
	var priv mldsa65.PrivateKey
	priv.Unpack((*[mldsa65.PrivateKeySize]byte)(raw))
	return &priv, nil
}

// SignPQ produces a deterministic FIPS 204 ML-DSA-65 signature over msg with domain separation.
func SignPQ(priv *mldsa65.PrivateKey, msg []byte) (string, error) {
	if priv == nil {
		return "", errors.New("pq private key is nil")
	}
	var sig [mldsa65.SignatureSize]byte
	if err := mldsa65.SignTo(priv, msg, []byte(pqEnvelopeContext), false, sig[:]); err != nil {
		return "", fmt.Errorf("ml-dsa-65 sign: %w", err)
	}
	return b64.EncodeToString(sig[:]), nil
}

// VerifyPQ checks a base64url-encoded FIPS 204 ML-DSA-65 signature over msg.
func VerifyPQ(pub *mldsa65.PublicKey, msg []byte, sigB64 string) error {
	if pub == nil {
		return errors.New("pq public key is nil")
	}
	sig, err := b64.DecodeString(sigB64)
	if err != nil || len(sig) != mldsa65.SignatureSize {
		return fmt.Errorf("pq signature must be base64url of %d bytes", mldsa65.SignatureSize)
	}
	if !mldsa65.Verify(pub, msg, []byte(pqEnvelopeContext), sig) {
		return errors.New("pq signature does not match")
	}
	return nil
}

// SealHybrid serializes env and dual-signs the envelope bytes with both Ed25519 (v0.2 compat)
// and FIPS 204 ML-DSA-65 (post-quantum security).
func SealHybrid(env Envelope, edKey ed25519.PrivateKey, pqKey *mldsa65.PrivateKey) (Wire, error) {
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
	pqSig, err := SignPQ(pqKey, data)
	if err != nil {
		return Wire{}, err
	}
	return Wire{
		Envelope:    string(data),
		Signature:   EncodeSignature(ed25519.Sign(edKey, data)),
		PQSignature: pqSig,
	}, nil
}

// VerifyHybrid checks the Ed25519 signature and, when pqPub is non-nil, also requires and
// verifies the ML-DSA-65 signature.
func (w Wire) VerifyHybrid(edPub ed25519.PublicKey, pqPub *mldsa65.PublicKey) error {
	if err := w.Verify(edPub); err != nil {
		return err
	}
	if pqPub != nil {
		if w.PQSignature == "" {
			return errors.New("missing required pqSignature for PQ-enabled sender")
		}
		if err := VerifyPQ(pqPub, []byte(w.Envelope), w.PQSignature); err != nil {
			return err
		}
	}
	return nil
}

// OpenHybrid verifies both Ed25519 and (when pqPub is non-nil) ML-DSA-65 signatures, then
// parses and checks the envelope against now.
func (w Wire) OpenHybrid(edPub ed25519.PublicKey, pqPub *mldsa65.PublicKey, now time.Time) (Envelope, error) {
	if err := w.VerifyHybrid(edPub, pqPub); err != nil {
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
