package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

func record(t *testing.T, recorder *Recorder, count int) {
	t.Helper()
	for range count {
		if err := recorder.Record(context.Background(), "mcp.tool.completed", "support-triage", map[string]any{"tool": "tickets.read"}); err != nil {
			t.Fatal(err)
		}
	}
}

// restart returns a second gateway with the same key and database.
func restart(t *testing.T, recorder *Recorder, st store.AuditStore) *Recorder {
	t.Helper()
	next, err := NewRecorder(st, recorder.encryptor)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func verify(t *testing.T, recorder *Recorder, logged map[string]int64) (Summary, []string) {
	t.Helper()
	var problems []string
	summary, err := recorder.Verify(context.Background(), logged, nil, func(problem string) {
		problems = append(problems, problem)
	})
	if err != nil {
		t.Fatal(err)
	}
	return summary, problems
}

func chainEnds(t *testing.T, st store.AuditStore) map[string]int64 {
	t.Helper()
	ends, err := st.AuditChainEnds(context.Background(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return ends
}

func TestQuietGatewayHasOneChain(t *testing.T) {
	t.Parallel()
	recorder, st := newTestRecorder(t)
	record(t, recorder, 5)
	if ends := slices.Collect(maps.Values(chainEnds(t, st))); !slices.Equal(ends, []int64{5}) {
		t.Errorf("chain ends = %v, want one chain with 5 records", ends)
	}
	if summary, problems := verify(t, recorder, nil); summary != (Summary{Records: 5, Chains: 1}) || problems != nil {
		t.Errorf("Verify() = %+v, %q", summary, problems)
	}
}

func TestVerifyCountsRecordsOfOlderKeys(t *testing.T) {
	t.Parallel()
	first, st := newTestRecorder(t)
	record(t, first, 5)
	wrapper, err := envelope.NewAESGCMKeyWrapper("new-key", bytes.Repeat([]byte{0x42}, envelope.DEKSize))
	if err != nil {
		t.Fatal(err)
	}
	encryptor, err := envelope.NewEncryptor(wrapper, mustWrapper(t))
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewRecorder(st, encryptor)
	if err != nil {
		t.Fatal(err)
	}
	record(t, second, 3)
	if summary, problems := verify(t, second, nil); summary != (Summary{Records: 8, Chains: 2, OlderKey: 5}) || problems != nil {
		t.Errorf("Verify() = %+v, %q", summary, problems)
	}
}

func TestSeveralGatewaysWriteAtTheSameTime(t *testing.T) {
	t.Parallel()
	first, st := newTestRecorder(t)
	var wait sync.WaitGroup
	for _, recorder := range []*Recorder{first, restart(t, first, st), restart(t, first, st)} {
		for range 20 {
			wait.Go(func() { record(t, recorder, 5) })
		}
	}
	wait.Wait()
	summary, problems := verify(t, first, chainEnds(t, st))
	if summary.Records != 300 || problems != nil {
		t.Errorf("Verify() = %+v, %q", summary, problems)
	}
	if summary.Chains > 3*maxChains {
		t.Errorf("%d chains, want at most %d for each gateway", summary.Chains, maxChains)
	}
}

func TestVerifyFindsTheCutOffEnd(t *testing.T) {
	t.Parallel()
	recorder, st := newTestRecorder(t)
	var log bytes.Buffer
	WithLogger(slog.New(slog.NewJSONHandler(&log, nil)))(recorder)
	record(t, recorder, 5)
	chain := slices.Collect(maps.Keys(chainEnds(t, st)))[0]
	logged, err := ReadLog(&log)
	if err != nil || !maps.Equal(logged, map[string]int64{chain: 5}) {
		t.Fatalf("ReadLog() = %v, %v", logged, err)
	}
	want := []string{"chain " + chain + ": records 4 to 5 are missing"}

	cut := &cutStore{AuditStore: st, chain: chain, after: 3}
	if _, problems := verify(t, restart(t, recorder, cut), logged); !slices.Equal(problems, want) {
		t.Errorf("with the log: problems = %q, want %q", problems, want)
	}
	if _, problems := verify(t, restart(t, recorder, cut), nil); problems != nil {
		t.Errorf("without the log, nobody can know: problems = %q", problems)
	}

	// The next gateway knows how long the chain was.
	record(t, restart(t, recorder, st), 1)
	if _, problems := verify(t, restart(t, recorder, cut), nil); !slices.Equal(problems, want) {
		t.Errorf("with another chain: problems = %q, want %q", problems, want)
	}
	cut.after = 0
	want = []string{"chain " + chain + ": records 1 to 5 are missing"}
	if _, problems := verify(t, restart(t, recorder, cut), nil); !slices.Equal(problems, want) {
		t.Errorf("whole chain: problems = %q, want %q", problems, want)
	}
}

// cutStore hides the end of a chain.
type cutStore struct {
	store.AuditStore
	chain string
	after int64
}

func (s *cutStore) ListAuditChains(ctx context.Context, visit func(store.AuditEvent) error) error {
	return s.AuditStore.ListAuditChains(ctx, func(event store.AuditEvent) error {
		if event.Chain == s.chain && event.Position > s.after {
			return nil
		}
		return visit(event)
	})
}

// If the database stored a record but the answer got lost, the next record must
// not take the same position, and there must be no gap.
func TestLostAnswerFromTheDatabase(t *testing.T) {
	t.Parallel()
	recorder, st := newTestRecorder(t)
	flaky := &flakyStore{Store: st}
	recorder.store = flaky
	record(t, recorder, 2)
	for _, stored := range []bool{true, false} {
		flaky.fail, flaky.stored = true, stored
		if err := recorder.Record(context.Background(), "event", "agent", nil); err == nil {
			t.Fatal("Record() error = nil")
		}
		flaky.fail = false
		record(t, recorder, 2)
	}
	summary, problems := verify(t, recorder, chainEnds(t, st))
	if summary != (Summary{Records: 7, Chains: 3}) || problems != nil {
		t.Errorf("Verify() = %+v, %q", summary, problems)
	}
}

// The log is the only place that has a record which the database refused. So the
// check with the log must find it, and one with an answer that got lost must not
// look like a problem.
func TestRecordThatWasNotStored(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		stored  bool
		missing int
	}{
		"the database is down":         {stored: false, missing: 1},
		"only its answer did not come": {stored: true, missing: 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			recorder, st := newTestRecorder(t)
			var log bytes.Buffer
			WithLogger(slog.New(slog.NewJSONHandler(&log, nil)))(recorder)
			record(t, recorder, 2)
			recorder.store = &flakyStore{Store: st, fail: true, stored: test.stored}
			log.Reset()
			err := recorder.Record(context.Background(), "mcp.tool.completed", "support-triage", map[string]any{
				"tool": "billing.refund", "outcome": "allowed", "session_id": "session-1",
				"request": map[string]any{"arguments": "a customer secret"}, "response": "another secret",
			})
			if err == nil {
				t.Fatal("Record() error = nil")
			}

			var line map[string]any
			if err := json.Unmarshal(log.Bytes(), &line); err != nil {
				t.Fatalf("want one log line, got %q: %v", log.String(), err)
			}
			for field, want := range map[string]any{
				"level": "ERROR", "msg": "audit", "stored": false, "event_type": "mcp.tool.completed", "agent_id": "support-triage",
				"tool": "billing.refund", "outcome": "allowed", "session_id": "session-1", "position": 3.0,
			} {
				if line[field] != want {
					t.Errorf("%s = %v, want %v", field, line[field], want)
				}
			}
			if strings.Contains(log.String(), "secret") {
				t.Errorf("the log line contains an argument or a result: %s", log.String())
			}

			logged, err := ReadLog(&log)
			if err != nil {
				t.Fatal(err)
			}
			if _, problems := verify(t, recorder, logged); len(problems) != test.missing {
				t.Errorf("Verify() problems = %q, want %d", problems, test.missing)
			}
		})
	}
}

type flakyStore struct {
	*memory.Store
	fail, stored bool
}

func (s *flakyStore) AppendAuditEvent(ctx context.Context, event store.AuditEvent) error {
	if s.fail && !s.stored {
		return errors.New("connection lost")
	}
	if err := s.Store.AppendAuditEvent(ctx, event); err != nil {
		return err
	}
	if s.fail {
		return errors.New("connection lost")
	}
	return nil
}

func TestRecordWaitsForAFreeChain(t *testing.T) {
	t.Parallel()
	recorder, _ := newTestRecorder(t)
	for range maxChains {
		recorder.slots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := recorder.appendToChain(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the timeout", err)
	}
	<-recorder.slots
	record(t, recorder, 1)
}

func TestReadLog(t *testing.T) {
	t.Parallel()
	log := strings.Join([]string{
		`{"level":"INFO","msg":"audit","chain":"a","position":2}`,
		`[pod/gateway-1/gateway] {"level":"INFO","msg":"audit","chain":"b","position":7}`,
		`{"level":"INFO","msg":"audit","chain":"a","position":1}`,
		`{"level":"INFO","msg":"HTTP server listening","chain":"c","position":9}`,
		`{"level":"INFO","msg":"audit"}`,
		`panic: {"msg`,
		`{"level":"INFO","msg":"audit","chain":"a","position":3}`,
	}, "\n")
	ends, err := ReadLog(strings.NewReader(log))
	if err != nil || fmt.Sprint(ends) != "map[a:3 b:7]" {
		t.Errorf("ReadLog() = %v, %v", ends, err)
	}
}
