package envelope

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// AESGCMKeyWrapper wraps per-record DEKs with a local AES-256-GCM key
// encryption key (KEK). It is intended for local development and CI; production
// deployments can substitute an AWS KMS implementation of KeyWrapper.
type AESGCMKeyWrapper struct {
	keyID  string
	aead   cipher.AEAD
	random io.Reader
}

// NewAESGCMKeyWrapper creates a local KEK wrapper from a 32-byte AES-256 key.
func NewAESGCMKeyWrapper(keyID string, kek []byte) (*AESGCMKeyWrapper, error) {
	if keyID == "" {
		return nil, errors.New("envelope: key ID is required")
	}
	if len(kek) != DEKSize {
		return nil, fmt.Errorf("%w: KEK must be %d bytes", ErrInvalidKey, DEKSize)
	}
	keyCopy := make([]byte, len(kek))
	copy(keyCopy, kek)
	block, err := aes.NewCipher(keyCopy)
	if err != nil {
		return nil, fmt.Errorf("%w: create AES cipher", ErrInvalidKey)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: create GCM", ErrInvalidKey)
	}
	return &AESGCMKeyWrapper{keyID: keyID, aead: aead, random: rand.Reader}, nil
}

// KeyID returns the configured KEK identifier.
func (w *AESGCMKeyWrapper) KeyID() string {
	return w.keyID
}

// WrapDEK encrypts dek with the KEK using a fresh nonce and AAD(eventID, agentID).
// Output format is nonce || ciphertext.
func (w *AESGCMKeyWrapper) WrapDEK(ctx context.Context, dek []byte, eventID, agentID string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(dek) != DEKSize {
		return nil, fmt.Errorf("%w: DEK must be %d bytes", ErrInvalidKey, DEKSize)
	}
	if eventID == "" || agentID == "" {
		return nil, errors.New("envelope: event ID and agent ID are required for wrapping")
	}
	nonce := make([]byte, w.aead.NonceSize())
	if _, err := io.ReadFull(w.random, nonce); err != nil {
		return nil, fmt.Errorf("envelope: generate wrap nonce: %w", err)
	}
	sealed := w.aead.Seal(nil, nonce, dek, AAD(eventID, agentID))
	wrapped := make([]byte, 0, len(nonce)+len(sealed))
	wrapped = append(wrapped, nonce...)
	wrapped = append(wrapped, sealed...)
	return wrapped, nil
}

// UnwrapDEK authenticates and decrypts a wrapped DEK using AAD(eventID, agentID).
func (w *AESGCMKeyWrapper) UnwrapDEK(ctx context.Context, wrapped []byte, eventID, agentID string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	nonceSize := w.aead.NonceSize()
	if len(wrapped) <= nonceSize {
		return nil, fmt.Errorf("%w: wrapped DEK too short", ErrDecrypt)
	}
	if eventID == "" || agentID == "" {
		return nil, fmt.Errorf("%w: missing AAD identifiers", ErrDecrypt)
	}
	nonce := wrapped[:nonceSize]
	ciphertext := wrapped[nonceSize:]
	dek, err := w.aead.Open(nil, nonce, ciphertext, AAD(eventID, agentID))
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap DEK authentication failed", ErrDecrypt)
	}
	if len(dek) != DEKSize {
		clear(dek)
		return nil, fmt.Errorf("%w: unexpected DEK length", ErrDecrypt)
	}
	return dek, nil
}
