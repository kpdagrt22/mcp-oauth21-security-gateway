// Package envelope implements AES-256-GCM envelope encryption with per-record
// data encryption keys wrapped by a pluggable KeyWrapper.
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

const (
	// DEKSize is the required data-encryption key length in bytes (AES-256).
	DEKSize = 32
	// NonceSize is the required GCM nonce length in bytes.
	NonceSize = 12
)

var (
	// ErrInvalidKey indicates a malformed encryption key.
	ErrInvalidKey = errors.New("envelope: invalid key")
	// ErrDecrypt indicates decryption or authentication failed.
	ErrDecrypt = errors.New("envelope: decryption failed")
)

// KeyWrapper wraps and unwraps per-record data encryption keys. Implementations
// may use a local AES-256-GCM KEK or a cloud KMS key with encryption context
// derived from eventID and agentID.
type KeyWrapper interface {
	KeyID() string
	WrapDEK(ctx context.Context, dek []byte, eventID, agentID string) ([]byte, error)
	UnwrapDEK(ctx context.Context, wrapped []byte, eventID, agentID string) ([]byte, error)
}

// Encrypted holds all fields persisted for an encrypted audit record.
type Encrypted struct {
	KeyID      string
	WrappedDEK []byte
	Nonce      []byte
	Ciphertext []byte
}

// Encryptor encrypts plaintext with a fresh random DEK and nonce per record.
type Encryptor struct {
	wrapper KeyWrapper
	random  io.Reader
}

// NewEncryptor constructs an Encryptor using crypto/rand.
func NewEncryptor(wrapper KeyWrapper) (*Encryptor, error) {
	if wrapper == nil {
		return nil, errors.New("envelope: key wrapper is required")
	}
	if wrapper.KeyID() == "" {
		return nil, errors.New("envelope: key wrapper ID is required")
	}
	return &Encryptor{wrapper: wrapper, random: rand.Reader}, nil
}

// AAD returns the canonical additional authenticated data binding ciphertext
// and wrapped DEKs to one event and agent identity.
func AAD(eventID, agentID string) []byte {
	return []byte("mcp-oauth21-gateway:audit:v1\x00" + eventID + "\x00" + agentID)
}

// Encrypt generates a random 256-bit DEK and 12-byte nonce, seals plaintext
// with AES-256-GCM using AAD(eventID, agentID), and wraps the DEK.
func (e *Encryptor) Encrypt(ctx context.Context, plaintext []byte, eventID, agentID string) (Encrypted, error) {
	if eventID == "" || agentID == "" {
		return Encrypted{}, errors.New("envelope: event ID and agent ID are required for AAD")
	}
	if len(plaintext) == 0 {
		return Encrypted{}, errors.New("envelope: plaintext is required")
	}
	if err := ctx.Err(); err != nil {
		return Encrypted{}, err
	}

	dek := make([]byte, DEKSize)
	defer clear(dek)
	if _, err := io.ReadFull(e.random, dek); err != nil {
		return Encrypted{}, fmt.Errorf("envelope: generate DEK: %w", err)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return Encrypted{}, fmt.Errorf("envelope: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Encrypted{}, fmt.Errorf("envelope: create GCM: %w", err)
	}

	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(e.random, nonce); err != nil {
		return Encrypted{}, fmt.Errorf("envelope: generate nonce: %w", err)
	}
	aad := AAD(eventID, agentID)
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	wrapped, err := e.wrapper.WrapDEK(ctx, dek, eventID, agentID)
	if err != nil {
		return Encrypted{}, fmt.Errorf("envelope: wrap DEK: %w", err)
	}
	if len(wrapped) == 0 {
		return Encrypted{}, errors.New("envelope: wrapped DEK is empty")
	}

	return Encrypted{
		KeyID:      e.wrapper.KeyID(),
		WrappedDEK: wrapped,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}, nil
}

// Decrypt unwraps the DEK and authenticates/decrypts ciphertext using
// AAD(eventID, agentID).
func (e *Encryptor) Decrypt(ctx context.Context, encrypted Encrypted, eventID, agentID string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if eventID == "" || agentID == "" {
		return nil, fmt.Errorf("%w: missing AAD identifiers", ErrDecrypt)
	}
	if encrypted.KeyID != e.wrapper.KeyID() {
		return nil, fmt.Errorf("%w: unsupported key ID", ErrDecrypt)
	}
	if len(encrypted.Nonce) != NonceSize || len(encrypted.Ciphertext) == 0 || len(encrypted.WrappedDEK) == 0 {
		return nil, fmt.Errorf("%w: malformed envelope", ErrDecrypt)
	}

	dek, err := e.wrapper.UnwrapDEK(ctx, encrypted.WrappedDEK, eventID, agentID)
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap DEK", ErrDecrypt)
	}
	defer clear(dek)
	if len(dek) != DEKSize {
		return nil, fmt.Errorf("%w: invalid DEK length", ErrDecrypt)
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid DEK", ErrDecrypt)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: initialize GCM", ErrDecrypt)
	}
	plaintext, err := gcm.Open(nil, encrypted.Nonce, encrypted.Ciphertext, AAD(eventID, agentID))
	if err != nil {
		return nil, fmt.Errorf("%w: authenticate ciphertext", ErrDecrypt)
	}
	return plaintext, nil
}
