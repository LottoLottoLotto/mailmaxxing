package server

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// SigningKey is the key a server signs federation requests with.
type SigningKey struct {
	KID     string
	Private ed25519.PrivateKey
}

// Public returns the public half of the key.
func (k SigningKey) Public() ed25519.PublicKey { return k.Private.Public().(ed25519.PublicKey) }

// NewSigningKey wraps a private key, deriving its key id from the public key so the id is
// stable for as long as the key is.
func NewSigningKey(priv ed25519.PrivateKey) SigningKey {
	sum := sha256.Sum256(priv.Public().(ed25519.PublicKey))
	return SigningKey{KID: base64.RawURLEncoding.EncodeToString(sum[:9]), Private: priv}
}

// LoadOrCreateKey reads the PKCS#8 PEM key at path, generating it (mode 0600) if it does not exist.
func LoadOrCreateKey(path string) (SigningKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return createKey(path)
	}
	if err != nil {
		return SigningKey{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return SigningKey{}, fmt.Errorf("%s: not a PEM private key", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return SigningKey{}, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return SigningKey{}, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return NewSigningKey(priv), nil
}

func createKey(path string) (SigningKey, error) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return SigningKey{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return SigningKey{}, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return SigningKey{}, err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return SigningKey{}, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return SigningKey{}, err
	}
	if err := f.Close(); err != nil {
		return SigningKey{}, err
	}
	return NewSigningKey(priv), nil
}
