package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

// slowStore is a database that is busy until the test lets a write go on.
type slowStore struct {
	*memory.Store
	next chan error // the result of the next write

	mu     sync.Mutex
	writes []int // how many records each one has
}

func (s *slowStore) AppendAuditEvents(ctx context.Context, events ...store.AuditEvent) error {
	s.mu.Lock()
	s.writes = append(s.writes, len(events))
	s.mu.Unlock()
	select {
	case err := <-s.next:
		if err != nil {
			return err
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.Store.AppendAuditEvents(ctx, events...)
}

// eventually waits until the condition holds for the recorder.
func eventually(t *testing.T, recorder *Recorder, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		recorder.mu.Lock()
		ok := condition()
		recorder.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("this does not happen")
		}
	}
}

// busyRecorder has a record in each of its chains that the database is still writing, and
// then this many that wait. It returns a function that waits for all results.
func busyRecorder(t *testing.T, waiting int, content func(i int) any) (*Recorder, *slowStore, func() []error) {
	t.Helper()
	recorder, st := newTestRecorder(t)
	slow := &slowStore{Store: st, next: make(chan error)}
	recorder.store = slow
	errs := make([]error, maxChains+waiting)
	var group sync.WaitGroup
	for i := range errs {
		group.Go(func() { errs[i] = recorder.Record(context.Background(), "event", "agent", content(i-maxChains)) })
		eventually(t, recorder, func() bool {
			slow.mu.Lock()
			defer slow.mu.Unlock()
			return len(slow.writes) == min(i+1, maxChains) && len(recorder.waiting) == max(i+1-maxChains, 0)
		})
	}
	return recorder, slow, func() []error { group.Wait(); return errs }
}

func TestRecordsThatWaitAreWrittenTogether(t *testing.T) {
	t.Parallel()
	recorder, slow, results := busyRecorder(t, maxTogether+20, func(int) any { return nil })
	for range maxChains + 2 {
		slow.next <- nil
	}
	for i, err := range results() {
		if err != nil {
			t.Errorf("record %d: %v", i, err)
		}
	}
	slices.Sort(slow.writes)
	if got := fmt.Sprint(slow.writes); got != fmt.Sprintf("[1 1 1 1 20 %d]", maxTogether) {
		t.Errorf("records per write = %s", got)
	}
	summary, problems := verify(t, recorder, chainEnds(t, slow.Store))
	if summary != (Summary{Records: maxChains + maxTogether + 20, Chains: maxChains}) || problems != nil {
		t.Errorf("Verify() = %+v, %q", summary, problems)
	}
	eventually(t, recorder, func() bool { return recorder.writers == 0 })
}

// If a write fails, nobody knows which of its records are there. All of them have to be in
// the log, each with its own position.
func TestFailedWriteWithSeveralRecords(t *testing.T) {
	t.Parallel()
	recorder, slow, results := busyRecorder(t, 3, func(int) any { return nil })
	var log bytes.Buffer
	recorder.logger = slog.New(slog.NewJSONHandler(&log, nil))
	for range maxChains {
		slow.next <- nil
	}
	slow.next <- errors.New("connection lost")
	failed := 0
	for _, err := range results() {
		if err != nil {
			failed++
		}
	}
	if failed != 3 || strings.Count(log.String(), `"stored":false`) != 3 {
		t.Errorf("%d records failed, want 3; log:\n%s", failed, log.String())
	}
	logged, err := ReadLog(&log)
	if err != nil {
		t.Fatal(err)
	}
	// The three are at the end of one chain.
	if _, problems := verify(t, recorder, logged); len(problems) != 1 || !strings.Contains(problems[0], "records 2 to 4 are missing") {
		t.Errorf("Verify() problems = %q", problems)
	}
}

// A record that nobody can encrypt must not take the others with it, or leave a gap.
func TestBadRecordAmongOthers(t *testing.T) {
	t.Parallel()
	recorder, slow, results := busyRecorder(t, 3, func(int) any { return nil })
	recorder.mu.Lock()
	recorder.waiting[1].record.AgentID = ""
	recorder.mu.Unlock()
	for range maxChains + 1 {
		slow.next <- nil
	}
	for i, err := range results() {
		if bad := i == maxChains+1; (err != nil) != bad {
			t.Errorf("record %d: error = %v", i, err)
		}
	}
	summary, problems := verify(t, recorder, chainEnds(t, slow.Store))
	if summary != (Summary{Records: maxChains + 2, Chains: maxChains}) || problems != nil {
		t.Errorf("Verify() = %+v, %q", summary, problems)
	}
}

func TestRecordThatWaitedTooLong(t *testing.T) {
	t.Parallel()
	recorder, slow, results := busyRecorder(t, 3, func(int) any { return nil })
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	recorder.mu.Lock()
	recorder.waiting[0].ctx = expired
	recorder.mu.Unlock()
	for range maxChains + 1 {
		slow.next <- nil
	}
	for i, err := range results() {
		if late := i == maxChains; errors.Is(err, context.Canceled) != late {
			t.Errorf("record %d: error = %v", i, err)
		}
	}
	if summary, problems := verify(t, recorder, chainEnds(t, slow.Store)); summary.Records != maxChains+2 || problems != nil {
		t.Errorf("Verify() = %+v, %q", summary, problems)
	}
}

// BenchmarkRecord is for the time without the database.
func BenchmarkRecord(b *testing.B) {
	wrapper, err := envelope.NewAESGCMKeyWrapper("k", make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	encryptor, err := envelope.NewEncryptor(wrapper)
	if err != nil {
		b.Fatal(err)
	}
	recorder, err := NewRecorder(memory.New(), encryptor)
	if err != nil {
		b.Fatal(err)
	}
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := recorder.Record(context.Background(), "event", "agent", map[string]any{"tool": "tickets.read"}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// Otherwise one record that waited almost too long would take the new ones with it.
func TestRecordThatWaitedAlmostTooLong(t *testing.T) {
	t.Parallel()
	recorder, slow, results := busyRecorder(t, 3, func(int) any { return nil })
	almost, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	recorder.mu.Lock()
	recorder.waiting[0].ctx = almost
	recorder.mu.Unlock()
	for range maxChains {
		slow.next <- nil
	}
	<-almost.Done()
	slow.next <- nil
	for i, err := range results() {
		if err != nil {
			t.Errorf("record %d: %v", i, err)
		}
	}
}
