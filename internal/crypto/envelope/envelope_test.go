package envelope

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func testWrapper(t *testing.T) *AESGCMKeyWrapper {
	t.Helper()
	kek := bytes.Repeat([]byte{0x42}, DEKSize)
	wrapper, err := NewAESGCMKeyWrapper("test-key", kek)
	if err != nil {
		t.Fatalf("NewAESGCMKeyWrapper() error = %v", err)
	}
	return wrapper
}

func TestEncryptDecryptRoundTripAndUniqueness(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	wrapper := testWrapper(t)
	encryptor, err := NewEncryptor(wrapper)
	if err != nil {
		t.Fatalf("NewEncryptor() error = %v", err)
	}
	plaintext := []byte(`{"trace":"sensitive"}`)

	first, err := encryptor.Encrypt(ctx, plaintext, "event-1", "agent-1")
	if err != nil {
		t.Fatalf("Encrypt(first) error = %v", err)
	}
	second, err := encryptor.Encrypt(ctx, plaintext, "event-1", "agent-1")
	if err != nil {
		t.Fatalf("Encrypt(second) error = %v", err)
	}
	if first.KeyID != "test-key" || len(first.Nonce) != NonceSize || len(first.WrappedDEK) == 0 || len(first.Ciphertext) == 0 {
		t.Fatalf("Encrypt() returned malformed envelope: %+v", first)
	}
	if bytes.Equal(first.Ciphertext, second.Ciphertext) || bytes.Equal(first.Nonce, second.Nonce) || bytes.Equal(first.WrappedDEK, second.WrappedDEK) {
		t.Fatal("encrypting the same plaintext twice reused ciphertext, nonce, or wrapped DEK")
	}
	if bytes.Contains(first.Ciphertext, []byte("sensitive")) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := encryptor.Decrypt(ctx, first, "event-1", "agent-1")
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt() = %q, want %q", got, plaintext)
	}
}

func TestDecryptRejectsTamperingAndWrongAAD(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	encryptor, err := NewEncryptor(testWrapper(t))
	if err != nil {
		t.Fatalf("NewEncryptor() error = %v", err)
	}
	encrypted, err := encryptor.Encrypt(ctx, []byte("trace payload"), "event-1", "agent-1")
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	clone := func(e Encrypted) Encrypted {
		return Encrypted{
			KeyID:      e.KeyID,
			WrappedDEK: append([]byte(nil), e.WrappedDEK...),
			Nonce:      append([]byte(nil), e.Nonce...),
			Ciphertext: append([]byte(nil), e.Ciphertext...),
		}
	}

	tests := []struct {
		name      string
		mutate    func(Encrypted) Encrypted
		eventID   string
		agentID   string
		wantError error
	}{
		{
			name: "ciphertext tamper",
			mutate: func(e Encrypted) Encrypted {
				e.Ciphertext[0] ^= 0xff
				return e
			},
			eventID: "event-1", agentID: "agent-1", wantError: ErrDecrypt,
		},
		{
			name: "nonce tamper",
			mutate: func(e Encrypted) Encrypted {
				e.Nonce[0] ^= 0xff
				return e
			},
			eventID: "event-1", agentID: "agent-1", wantError: ErrDecrypt,
		},
		{
			name: "wrapped DEK tamper",
			mutate: func(e Encrypted) Encrypted {
				e.WrappedDEK[len(e.WrappedDEK)-1] ^= 0xff
				return e
			},
			eventID: "event-1", agentID: "agent-1", wantError: ErrDecrypt,
		},
		{
			name: "wrong event AAD",
			mutate: func(e Encrypted) Encrypted {
				return e
			},
			eventID: "event-2", agentID: "agent-1", wantError: ErrDecrypt,
		},
		{
			name: "wrong agent AAD",
			mutate: func(e Encrypted) Encrypted {
				return e
			},
			eventID: "event-1", agentID: "agent-2", wantError: ErrDecrypt,
		},
		{
			name: "unknown key ID",
			mutate: func(e Encrypted) Encrypted {
				e.KeyID = "other-key"
				return e
			},
			eventID: "event-1", agentID: "agent-1", wantError: ErrDecrypt,
		},
		{
			name: "malformed nonce",
			mutate: func(e Encrypted) Encrypted {
				e.Nonce = e.Nonce[:4]
				return e
			},
			eventID: "event-1", agentID: "agent-1", wantError: ErrDecrypt,
		},
		{
			name: "empty ciphertext",
			mutate: func(e Encrypted) Encrypted {
				e.Ciphertext = nil
				return e
			},
			eventID: "event-1", agentID: "agent-1", wantError: ErrDecrypt,
		},
		{
			name: "empty wrapped DEK",
			mutate: func(e Encrypted) Encrypted {
				e.WrappedDEK = nil
				return e
			},
			eventID: "event-1", agentID: "agent-1", wantError: ErrDecrypt,
		},
		{
			name: "missing AAD identifier",
			mutate: func(e Encrypted) Encrypted {
				return e
			},
			eventID: "", agentID: "agent-1", wantError: ErrDecrypt,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			mutated := test.mutate(clone(encrypted))
			got, err := encryptor.Decrypt(ctx, mutated, test.eventID, test.agentID)
			if !errors.Is(err, test.wantError) {
				t.Fatalf("Decrypt() error = %v, want %v", err, test.wantError)
			}
			if got != nil {
				t.Fatalf("Decrypt() plaintext = %q on failure, want nil", got)
			}
		})
	}
}

func TestKeyWrappersAreKeyAndAADBound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dek := bytes.Repeat([]byte{0x11}, DEKSize)
	wrapperA := testWrapper(t)
	wrapperB, err := NewAESGCMKeyWrapper("test-key", bytes.Repeat([]byte{0x99}, DEKSize))
	if err != nil {
		t.Fatalf("NewAESGCMKeyWrapper(B) error = %v", err)
	}

	wrapped, err := wrapperA.WrapDEK(ctx, dek, "event-1", "agent-1")
	if err != nil {
		t.Fatalf("WrapDEK() error = %v", err)
	}
	unwrapped, err := wrapperA.UnwrapDEK(ctx, wrapped, "event-1", "agent-1")
	if err != nil || !bytes.Equal(unwrapped, dek) {
		t.Fatalf("UnwrapDEK() = %x, %v, want %x", unwrapped, err, dek)
	}
	if _, err := wrapperA.UnwrapDEK(ctx, wrapped, "event-2", "agent-1"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("UnwrapDEK(wrong event) error = %v, want ErrDecrypt", err)
	}
	if _, err := wrapperB.UnwrapDEK(ctx, wrapped, "event-1", "agent-1"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("UnwrapDEK(wrong KEK) error = %v, want ErrDecrypt", err)
	}
	if _, err := wrapperA.UnwrapDEK(ctx, []byte("short"), "event-1", "agent-1"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("UnwrapDEK(short) error = %v, want ErrDecrypt", err)
	}
}

func TestKeyReplacement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	newWrapper := func(id string, value byte) KeyWrapper {
		t.Helper()
		wrapper, err := NewAESGCMKeyWrapper(id, bytes.Repeat([]byte{value}, DEKSize))
		if err != nil {
			t.Fatal(err)
		}
		return wrapper
	}
	newEncryptor := func(wrapper KeyWrapper, others ...KeyWrapper) *Encryptor {
		t.Helper()
		encryptor, err := NewEncryptor(wrapper, others...)
		if err != nil {
			t.Fatal(err)
		}
		return encryptor
	}
	first, second := newWrapper("first", 1), newWrapper("second", 2)
	old, err := newEncryptor(first).Encrypt(ctx, []byte("old"), "event", "agent")
	if err != nil {
		t.Fatal(err)
	}
	both := newEncryptor(second, first)
	recent, err := both.Encrypt(ctx, []byte("new"), "event", "agent")
	if err != nil || recent.KeyID != "second" || both.KeyID() != "second" {
		t.Fatalf("Encrypt() with the key %q, %v, want the second one", recent.KeyID, err)
	}
	for want, encrypted := range map[string]Encrypted{"old": old, "new": recent} {
		if got, err := both.Decrypt(ctx, encrypted, "event", "agent"); err != nil || string(got) != want {
			t.Errorf("Decrypt() = %q, %v, want %q", got, err, want)
		}
	}
	if _, err := newEncryptor(second).Decrypt(ctx, old, "event", "agent"); !errors.Is(err, ErrDecrypt) || !strings.Contains(err.Error(), `no key with the ID "first"`) {
		t.Errorf("Decrypt() without the old key = %v", err)
	}
	// Somebody who can write to the database cannot choose another key.
	old.KeyID = "second"
	if _, err := both.Decrypt(ctx, old, "event", "agent"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("Decrypt() with the ID of the other key = %v, want ErrDecrypt", err)
	}
	if _, err := NewEncryptor(first, newWrapper("first", 3)); err == nil {
		t.Error("NewEncryptor() accepts two keys with the same ID")
	}
	if _, err := NewEncryptor(first, nil); err == nil {
		t.Error("NewEncryptor() accepts a missing key")
	}
}

func TestEnvelopeValidationAndContextErrors(t *testing.T) {
	t.Parallel()

	if _, err := NewAESGCMKeyWrapper("", make([]byte, DEKSize)); err == nil {
		t.Fatal("NewAESGCMKeyWrapper(empty ID) error = nil, want error")
	}
	if _, err := NewAESGCMKeyWrapper("id", make([]byte, 16)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewAESGCMKeyWrapper(short key) error = %v, want ErrInvalidKey", err)
	}
	if _, err := NewEncryptor(nil); err == nil {
		t.Fatal("NewEncryptor(nil) error = nil, want error")
	}
	if _, err := NewEncryptor(fakeWrapper{keyID: ""}); err == nil {
		t.Fatal("NewEncryptor(empty key ID) error = nil, want error")
	}

	wrapper := testWrapper(t)
	encryptor, err := NewEncryptor(wrapper)
	if err != nil {
		t.Fatalf("NewEncryptor() error = %v", err)
	}
	ctx := context.Background()
	if _, err := encryptor.Encrypt(ctx, []byte("x"), "", "agent"); err == nil {
		t.Fatal("Encrypt(missing event ID) error = nil, want error")
	}
	if _, err := encryptor.Encrypt(ctx, []byte("x"), "event", ""); err == nil {
		t.Fatal("Encrypt(missing agent ID) error = nil, want error")
	}
	if _, err := encryptor.Encrypt(ctx, []byte{}, "event", "agent"); err == nil {
		t.Fatal("Encrypt(empty plaintext) error = nil, want error")
	}
	if _, err := wrapper.WrapDEK(ctx, []byte("short"), "event", "agent"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("WrapDEK(short DEK) error = %v, want ErrInvalidKey", err)
	}
	if _, err := wrapper.WrapDEK(ctx, make([]byte, DEKSize), "", "agent"); err == nil {
		t.Fatal("WrapDEK(missing event) error = nil, want error")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := encryptor.Encrypt(canceled, []byte("x"), "event", "agent"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Encrypt(canceled) error = %v, want context.Canceled", err)
	}
	if _, err := encryptor.Decrypt(canceled, Encrypted{}, "event", "agent"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Decrypt(canceled) error = %v, want context.Canceled", err)
	}
	if _, err := wrapper.WrapDEK(canceled, make([]byte, DEKSize), "event", "agent"); !errors.Is(err, context.Canceled) {
		t.Fatalf("WrapDEK(canceled) error = %v, want context.Canceled", err)
	}
	if _, err := wrapper.UnwrapDEK(canceled, []byte("wrapped"), "event", "agent"); !errors.Is(err, context.Canceled) {
		t.Fatalf("UnwrapDEK(canceled) error = %v, want context.Canceled", err)
	}

	encryptor.random = failingReader{}
	if _, err := encryptor.Encrypt(ctx, []byte("x"), "event", "agent"); err == nil {
		t.Fatal("Encrypt(random failure) error = nil, want error")
	}
}

type fakeWrapper struct {
	keyID string
}

func (f fakeWrapper) KeyID() string { return f.keyID }
func (f fakeWrapper) WrapDEK(context.Context, []byte, string, string) ([]byte, error) {
	return nil, errors.New("wrap failed")
}
func (f fakeWrapper) UnwrapDEK(context.Context, []byte, string, string) ([]byte, error) {
	return nil, errors.New("unwrap failed")
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("random source failed")
}

func TestEncryptPropagatesWrapperFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	encryptor, err := NewEncryptor(fakeWrapper{keyID: "fake"})
	if err != nil {
		t.Fatalf("NewEncryptor() error = %v", err)
	}
	if _, err := encryptor.Encrypt(ctx, []byte("x"), "event", "agent"); err == nil {
		t.Fatal("Encrypt(wrapper failure) error = nil, want error")
	}

	valid, err := NewEncryptor(testWrapper(t))
	if err != nil {
		t.Fatalf("NewEncryptor(valid) error = %v", err)
	}
	encrypted, err := valid.Encrypt(ctx, []byte("x"), "event", "agent")
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	if _, err := encryptor.Decrypt(ctx, encrypted, "event", "agent"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Decrypt(key mismatch) error = %v, want ErrDecrypt", err)
	}
}

func TestLocalWrapperRandomSource(t *testing.T) {
	t.Parallel()
	wrapper := testWrapper(t)
	wrapper.random = rand.Reader
	if _, err := wrapper.WrapDEK(context.Background(), make([]byte, DEKSize), "event", "agent"); err != nil {
		t.Fatalf("WrapDEK() error = %v", err)
	}
	wrapper.random = failingReader{}
	if _, err := wrapper.WrapDEK(context.Background(), make([]byte, DEKSize), "event", "agent"); err == nil {
		t.Fatal("WrapDEK(random failure) error = nil, want error")
	}
}
