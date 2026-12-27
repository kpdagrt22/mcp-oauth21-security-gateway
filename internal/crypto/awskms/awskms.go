// Package awskms keeps the audit key in AWS KMS.
//
// One call to KMS for each record would be slow, and reading a million records would
// take hours. So KMS creates a data key every hour, and the records of this hour are
// encrypted with it. Each record contains the data key as KMS encrypted it. So only
// somebody who may ask KMS to decrypt can read the records, and the gateway itself does
// not have to be allowed to.
package awskms

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
)

const (
	renewAfter = time.Hour
	// maxAge is how long the gateway goes on with a data key if KMS does not answer.
	maxAge     = 24 * time.Hour
	retryAfter = time.Minute
	// callTimeout includes the retries of the AWS SDK.
	callTimeout = 10 * time.Second
	// maxDataKeys limits the memory for reading. That is a year of one gateway.
	maxDataKeys = 10_000

	formatVersion = 1
	headerSize    = 3 // the version and the length of the encrypted data key
)

// encryptionContext is a part of each request. KMS refuses to decrypt without it, a
// policy can ask for it, and CloudTrail shows it.
var encryptionContext = map[string]string{"purpose": "mcp-gateway-audit"}

// An alias can point to another key tomorrow, and then nobody can read the old records.
var keyARN = regexp.MustCompile(`^arn:aws[a-z-]*:kms:([a-z0-9-]+):[0-9]{12}:key/[A-Za-z0-9-]+$`)

// api is what the wrapper needs from KMS.
type api interface {
	GenerateDataKey(context.Context, *kms.GenerateDataKeyInput, ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error)
	Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// KeyWrapper wraps the key of each record with a data key from KMS.
type KeyWrapper struct {
	arn    string
	kms    api
	logger *slog.Logger

	mu       sync.Mutex // not held during a call to KMS, except for the first data key
	current  *dataKey
	renewing bool
	retryAt  time.Time

	readMu sync.Mutex
	read   map[string]readKey // by the encrypted data key
}

type dataKey struct {
	encrypted []byte
	wrapper   *envelope.AESGCMKeyWrapper
	created   time.Time
}

// readKey also remembers an error. Without the permission to decrypt, KMS would
// otherwise get a request for each record.
type readKey struct {
	wrapper *envelope.AESGCMKeyWrapper
	err     error
	until   time.Time // only with an error
}

// New uses the credentials that the AWS SDK finds, for example the role of the pod. It
// does not call KMS yet.
func New(ctx context.Context, arn string, logger *slog.Logger) (*KeyWrapper, error) {
	match := keyARN.FindStringSubmatch(arn)
	if match == nil {
		return nil, fmt.Errorf("awskms: %q is not the ARN of a KMS key; an alias does not work", arn)
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(match[1]))
	if err != nil {
		return nil, fmt.Errorf("awskms: load the AWS configuration: %w", err)
	}
	return newKeyWrapper(arn, kms.NewFromConfig(cfg), logger), nil
}

func newKeyWrapper(arn string, client api, logger *slog.Logger) *KeyWrapper {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &KeyWrapper{arn: arn, kms: client, logger: logger, read: map[string]readKey{}}
}

// KeyID returns the ARN of the key.
func (w *KeyWrapper) KeyID() string {
	return w.arn
}

// Check gets the first data key. If the gateway may not use the KMS key, it should find
// out when it starts, and not at the first call of an agent.
func (w *KeyWrapper) Check(ctx context.Context) error {
	_, err := w.dataKey(ctx)
	return err
}

// WrapDEK encrypts the key of a record. The result is the version, the length of the
// encrypted data key, this key, and what envelope.AESGCMKeyWrapper makes of dek.
func (w *KeyWrapper) WrapDEK(ctx context.Context, dek []byte, eventID, agentID string) ([]byte, error) {
	key, err := w.dataKey(ctx)
	if err != nil {
		return nil, err
	}
	sealed, err := key.wrapper.WrapDEK(ctx, dek, eventID, agentID)
	if err != nil {
		return nil, err
	}
	wrapped := make([]byte, 0, headerSize+len(key.encrypted)+len(sealed))
	wrapped = append(wrapped, formatVersion)
	wrapped = binary.BigEndian.AppendUint16(wrapped, uint16(len(key.encrypted))) //nolint:gosec // G115: newDataKey checks the length.
	wrapped = append(wrapped, key.encrypted...)
	return append(wrapped, sealed...), nil
}

// UnwrapDEK decrypts the key of a record. It asks KMS once for each data key.
func (w *KeyWrapper) UnwrapDEK(ctx context.Context, wrapped []byte, eventID, agentID string) ([]byte, error) {
	if len(wrapped) < headerSize || wrapped[0] != formatVersion {
		return nil, fmt.Errorf("%w: unknown format of a key from KMS", envelope.ErrDecrypt)
	}
	end := headerSize + int(binary.BigEndian.Uint16(wrapped[1:headerSize]))
	if len(wrapped) < end {
		return nil, fmt.Errorf("%w: the key from KMS is cut off", envelope.ErrDecrypt)
	}
	key, err := w.readKey(ctx, wrapped[headerSize:end])
	if err != nil {
		return nil, err
	}
	return key.UnwrapDEK(ctx, wrapped[end:], eventID, agentID)
}

// dataKey returns the current data key. After an hour, it gets the next one while the
// gateway goes on with the old one.
func (w *KeyWrapper) dataKey(ctx context.Context) (*dataKey, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if w.current == nil || now.Sub(w.current.created) >= maxAge {
		if now.Before(w.retryAt) {
			return nil, errors.New("awskms: AWS KMS did not give a data key a moment ago")
		}
		key, err := w.newDataKey(ctx)
		if err != nil {
			// Not every call of an agent should wait for the timeout.
			w.retryAt = now.Add(callTimeout)
			return nil, err
		}
		w.current = key
		return key, nil
	}
	if now.Sub(w.current.created) >= renewAfter && !w.renewing && !now.Before(w.retryAt) {
		w.renewing = true
		go w.renew(context.WithoutCancel(ctx))
	}
	return w.current, nil
}

func (w *KeyWrapper) renew(ctx context.Context) {
	key, err := w.newDataKey(ctx)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.renewing = false
	if err != nil {
		w.retryAt = time.Now().Add(retryAfter)
		w.logger.WarnContext(ctx, "AWS KMS gives no new data key for the audit trail; the gateway goes on with the last one for up to a day",
			"since", w.current.created, "error", err)
		return
	}
	w.current = key
}

func (w *KeyWrapper) newDataKey(ctx context.Context) (*dataKey, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	output, err := w.kms.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{
		KeyId: &w.arn, KeySpec: types.DataKeySpecAes256, EncryptionContext: encryptionContext,
	})
	if err != nil {
		return nil, fmt.Errorf("awskms: get a data key: %w", err)
	}
	defer clear(output.Plaintext)
	if size := len(output.CiphertextBlob); size == 0 || size > 1<<16-1 {
		return nil, fmt.Errorf("awskms: the encrypted data key has %d bytes", size)
	}
	wrapper, err := envelope.NewAESGCMKeyWrapper(w.arn, output.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("awskms: use the data key: %w", err)
	}
	return &dataKey{encrypted: output.CiphertextBlob, wrapper: wrapper, created: time.Now()}, nil
}

func (w *KeyWrapper) readKey(ctx context.Context, encrypted []byte) (*envelope.AESGCMKeyWrapper, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()
	key, ok := w.read[string(encrypted)]
	if ok && (key.err == nil || time.Now().Before(key.until)) {
		return key.wrapper, key.err
	}
	key = readKey{}
	key.wrapper, key.err = w.decrypt(ctx, encrypted)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if key.err != nil {
		key.until = time.Now().Add(retryAfter)
	}
	if len(w.read) >= maxDataKeys {
		clear(w.read)
	}
	w.read[string(encrypted)] = key
	return key.wrapper, key.err
}

func (w *KeyWrapper) decrypt(ctx context.Context, encrypted []byte) (*envelope.AESGCMKeyWrapper, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	// With the ARN, KMS refuses a data key from another KMS key. Otherwise, somebody
	// who can write to the database could bring records with a key of their own.
	output, err := w.kms.Decrypt(ctx, &kms.DecryptInput{
		CiphertextBlob: encrypted, KeyId: aws.String(w.arn), EncryptionContext: encryptionContext,
	})
	if err != nil {
		return nil, fmt.Errorf("awskms: decrypt a data key: %w", err)
	}
	defer clear(output.Plaintext)
	wrapper, err := envelope.NewAESGCMKeyWrapper(w.arn, output.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("awskms: use the data key: %w", err)
	}
	return wrapper, nil
}
