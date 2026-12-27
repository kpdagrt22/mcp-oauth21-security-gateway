package awskms

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
)

const (
	testARN  = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	otherARN = "arn:aws:kms:eu-central-1:444455556666:key/mrk-1234abcd12ab34cd56ef1234567890ab"
)

// fakeKMS has every key. A data key that it encrypted is the ARN and a random name.
type fakeKMS struct {
	mu        sync.Mutex
	plaintext map[string][]byte
	down      error // for new data keys
	denied    error // for decryption
	generated int
	decrypted int
}

func (f *fakeKMS) GenerateDataKey(_ context.Context, in *kms.GenerateDataKeyInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.generated++
	if f.down != nil {
		return nil, f.down
	}
	if in.KeySpec != "AES_256" || !maps.Equal(in.EncryptionContext, map[string]string{"purpose": "mcp-gateway-audit"}) {
		return nil, errors.New("wrong request")
	}
	key := make([]byte, envelope.DEKSize)
	_, _ = rand.Read(key)
	encrypted := *in.KeyId + " " + rand.Text()
	if f.plaintext == nil {
		f.plaintext = map[string][]byte{}
	}
	f.plaintext[encrypted] = key
	return &kms.GenerateDataKeyOutput{Plaintext: bytes.Clone(key), CiphertextBlob: []byte(encrypted)}, nil
}

func (f *fakeKMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decrypted++
	if f.denied != nil {
		return nil, f.denied
	}
	key, ok := f.plaintext[string(in.CiphertextBlob)]
	if !ok || !strings.HasPrefix(string(in.CiphertextBlob), *in.KeyId+" ") ||
		!maps.Equal(in.EncryptionContext, map[string]string{"purpose": "mcp-gateway-audit"}) {
		return nil, errors.New("IncorrectKeyException")
	}
	return &kms.DecryptOutput{Plaintext: bytes.Clone(key)}, nil
}

func (f *fakeKMS) set(down, denied error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down, f.denied = down, denied
}

var dek = bytes.Repeat([]byte{9}, envelope.DEKSize)

func wrap(t *testing.T, w *KeyWrapper) []byte {
	t.Helper()
	wrapped, err := w.WrapDEK(t.Context(), dek, "event", "agent")
	if err != nil {
		t.Fatal(err)
	}
	return wrapped
}

func unwrap(t *testing.T, w *KeyWrapper, wrapped []byte) {
	t.Helper()
	if got, err := w.UnwrapDEK(t.Context(), wrapped, "event", "agent"); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("UnwrapDEK() = %x, %v", got, err)
	}
}

func TestOneRequestForManyRecords(t *testing.T) {
	t.Parallel()
	service := &fakeKMS{}
	gateway, auditor := newKeyWrapper(testARN, service, nil), newKeyWrapper(testARN, service, nil)
	var records [][]byte
	for range 1000 {
		records = append(records, wrap(t, gateway))
	}
	for _, record := range records {
		unwrap(t, auditor, record)
	}
	if service.generated != 1 || service.decrypted != 1 {
		t.Errorf("%d and %d requests to KMS, want one for writing and one for reading", service.generated, service.decrypted)
	}
	if bytes.Equal(records[0], records[1]) {
		t.Error("two records have the same wrapped key")
	}
}

func TestNewDataKeyEveryHour(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		service := &fakeKMS{}
		gateway := newKeyWrapper(testARN, service, nil)
		first := wrap(t, gateway)
		time.Sleep(renewAfter - time.Second)
		wrap(t, gateway)
		if service.generated != 1 {
			t.Fatalf("%d data keys in the first hour, want 1", service.generated)
		}
		time.Sleep(time.Second)
		for range 10 {
			wrap(t, gateway) // starts one request, and does not wait for it
		}
		synctest.Wait()
		second := wrap(t, gateway)
		if service.generated != 2 || bytes.Equal(first[:100], second[:100]) {
			t.Errorf("%d data keys after an hour, want a second one", service.generated)
		}
		auditor := newKeyWrapper(testARN, service, nil)
		unwrap(t, auditor, first)
		unwrap(t, auditor, second)
	})
}

func TestGatewayGoesOnWithoutKMSForADay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		service := &fakeKMS{}
		gateway := newKeyWrapper(testARN, service, nil)
		wrap(t, gateway)
		service.set(errors.New("KMS is down"), nil)
		for range 23 * 60 {
			time.Sleep(time.Minute)
			wrap(t, gateway)
		}
		synctest.Wait()
		if tries := service.generated; tries < 1000 || tries > 23*60 {
			t.Errorf("%d requests in 23 hours, want about one a minute after the first hour", tries)
		}

		time.Sleep(time.Hour)
		if _, err := gateway.WrapDEK(t.Context(), dek, "event", "agent"); err == nil || !strings.Contains(err.Error(), "KMS is down") {
			t.Fatalf("WrapDEK() after a day = %v, want the error", err)
		}
		before := service.generated
		if _, err := gateway.WrapDEK(t.Context(), dek, "event", "agent"); err == nil || service.generated != before {
			t.Errorf("WrapDEK() right after an error = %v with %d more requests, want an error at once", err, service.generated-before)
		}

		service.set(nil, nil)
		time.Sleep(callTimeout)
		wrap(t, gateway)
	})
}

func TestReadingWithoutPermission(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		service := &fakeKMS{denied: errors.New("AccessDeniedException")}
		gateway := newKeyWrapper(testARN, service, nil)
		record := wrap(t, gateway)
		for range 100 {
			if _, err := gateway.UnwrapDEK(t.Context(), record, "event", "agent"); err == nil || !strings.Contains(err.Error(), "AccessDeniedException") {
				t.Fatalf("UnwrapDEK() = %v, want the reason", err)
			}
		}
		if service.decrypted != 1 {
			t.Errorf("%d requests for one data key, want 1", service.decrypted)
		}
		service.set(nil, nil)
		time.Sleep(retryAfter)
		unwrap(t, gateway, record)
	})
}

func TestChangedRecords(t *testing.T) {
	t.Parallel()
	service := &fakeKMS{}
	wrapper := newKeyWrapper(testARN, service, nil)
	record := wrap(t, wrapper)
	if _, err := wrapper.UnwrapDEK(t.Context(), record, "event", "another agent"); !errors.Is(err, envelope.ErrDecrypt) {
		t.Errorf("UnwrapDEK() for another agent = %v, want ErrDecrypt", err)
	}
	version := bytes.Clone(record)
	version[0]++
	for name, changed := range map[string][]byte{"empty": nil, "version": version, "cut off": record[:20], "only the data key": record[:len(record)-60]} {
		if _, err := wrapper.UnwrapDEK(t.Context(), changed, "event", "agent"); !errors.Is(err, envelope.ErrDecrypt) {
			t.Errorf("%s: UnwrapDEK() = %v, want ErrDecrypt", name, err)
		}
	}
	// Somebody writes a record with their own KMS key into the database.
	forged := wrap(t, newKeyWrapper(otherARN, service, nil))
	if _, err := wrapper.UnwrapDEK(t.Context(), forged, "event", "agent"); err == nil {
		t.Error("UnwrapDEK() accepts a data key from another KMS key")
	}
}

func TestNewNeedsTheARNOfAKey(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		testARN:  true,
		otherARN: true,
		"arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab": true,
		"arn:aws:kms:eu-central-1:111122223333:alias/audit":                                      false,
		"alias/audit":                          false,
		"1234abcd-12ab-34cd-56ef-1234567890ab": false,
		"arn:aws:s3:::bucket":                  false,
		"":                                     false,
	} {
		if _, err := New(t.Context(), value, nil); (err == nil) != want {
			t.Errorf("New(%q) = %v, want accepted %t", value, err, want)
		}
	}
}
