package audit

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

var (
	november = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	december = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	today    = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
)

// at returns a gateway with this clock.
func at(t *testing.T, recorder *Recorder, st store.AuditStore, now time.Time) *Recorder {
	t.Helper()
	gateway, err := NewRecorder(st, recorder.encryptor, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	return gateway
}

func writeArchive(t *testing.T, recorder *Recorder, before time.Time) string {
	t.Helper()
	var archive bytes.Buffer
	if _, err := recorder.WriteArchive(context.Background(), &archive, before); err != nil {
		t.Fatal(err)
	}
	return archive.String()
}

func removeArchived(t *testing.T, recorder *Recorder, archive string) Removed {
	t.Helper()
	result, err := recorder.RemoveArchived(context.Background(), strings.NewReader(archive), func(eventID string, err error) {
		t.Errorf("record %s: %v", eventID, err)
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func verifyWith(t *testing.T, recorder *Recorder, archive string) (Summary, []string) {
	t.Helper()
	var problems []string
	summary, err := recorder.Verify(context.Background(), nil, strings.NewReader(archive), func(problem string) {
		problems = append(problems, problem)
	})
	if err != nil {
		t.Fatal(err)
	}
	return summary, problems
}

func TestArchiveAMonth(t *testing.T) {
	t.Parallel()
	seed, st := newTestRecorder(t)
	// This gateway runs through both months, so its chain ends up in both places.
	gateway := at(t, seed, st, november)
	record(t, gateway, 30)
	gateway.now = func() time.Time { return today.Add(-24 * time.Hour) }
	record(t, gateway, 5)

	operator := at(t, seed, st, today)
	archive := writeArchive(t, operator, december)
	if summary, problems := verifyWith(t, operator, archive); summary != (Summary{Records: 35, Chains: 1}) || problems != nil {
		t.Errorf("before the removal: %+v, %q", summary, problems)
	}
	if strings.Contains(archive, "tickets.read") {
		t.Error("the archive has the name of a tool in plain text")
	}
	if result := removeArchived(t, operator, archive); result != (Removed{Records: 30, Removed: 30}) {
		t.Errorf("RemoveArchived() = %+v", result)
	}

	// 5 records of the gateway, and the one that says what is in the archive.
	if summary, problems := verify(t, operator, nil); summary != (Summary{Records: 6, Chains: 2, Archived: 30}) || problems != nil {
		t.Errorf("without the archive: %+v, %q", summary, problems)
	}
	if summary, problems := verifyWith(t, operator, archive); summary != (Summary{Records: 36, Chains: 2}) || problems != nil {
		t.Errorf("with the archive: %+v, %q", summary, problems)
	}

	// An auditor has the file and the key, but no database.
	auditor := at(t, seed, memory.New(), today)
	var out bytes.Buffer
	err := auditor.ExportArchive(context.Background(), strings.NewReader(archive), &out, store.AuditFilter{AgentID: "support-triage"},
		"tickets.read", func(eventID string, err error) { t.Errorf("record %s: %v", eventID, err) })
	if lines := strings.Count(out.String(), "\n"); err != nil || lines != 30 {
		t.Errorf("ExportArchive() wrote %d records, %v", lines, err)
	}
	out.Reset()
	err = auditor.ExportArchive(context.Background(), strings.NewReader(archive), &out, store.AuditFilter{Since: december}, "", nil)
	if err != nil || out.Len() > 0 {
		t.Errorf("ExportArchive() ignores the filter: %q, %v", out.String(), err)
	}
}

// TestArchiveEveryMonth archives the records about earlier archives as well.
func TestArchiveEveryMonth(t *testing.T) {
	t.Parallel()
	seed, st := newTestRecorder(t)
	clock := november
	gateway := at(t, seed, st, clock)
	gateway.now = func() time.Time { return clock }
	record(t, gateway, 3)

	var archives string
	for month := range 4 {
		clock = clock.AddDate(0, 1, 0)
		if month == 1 {
			continue // The gateway has nothing to do this month.
		}
		operator := at(t, seed, st, clock)
		archive := writeArchive(t, operator, clock.AddDate(0, 0, -10))
		removeArchived(t, operator, archive)
		archives += archive
		record(t, gateway, 3)
	}
	operator := at(t, seed, st, clock)
	summary, problems := verify(t, operator, nil)
	// The last 3 records of the gateway, and the newest one about an archive.
	if summary != (Summary{Records: 4, Chains: 2, Archived: 11}) || problems != nil {
		t.Errorf("without the archives: %+v, %q", summary, problems)
	}
	if summary, problems = verifyWith(t, operator, archives); summary.Records != 15 || summary.Archived != 0 || problems != nil {
		t.Errorf("with all archives: %+v, %q", summary, problems)
	}
	// Somebody forgot the first file.
	_, last, _ := strings.Cut(archives, `"sha256"`)
	_, last, _ = strings.Cut(last, "\n")
	if summary, problems = verifyWith(t, operator, last); summary.Archived != 3 || problems != nil {
		t.Errorf("without the first archive: %+v, %q", summary, problems)
	}
}

// interruptedStore deletes the first records and then loses the connection.
type interruptedStore struct {
	*memory.Store
	left int
}

func (s *interruptedStore) RemoveAuditEvents(ctx context.Context, copies []store.AuditCopy) (int, error) {
	removed, _ := s.Store.RemoveAuditEvents(ctx, copies[:min(s.left, len(copies))])
	s.left = 0
	return removed, errors.New("connection lost")
}

func TestInterruptedRemoval(t *testing.T) {
	t.Parallel()
	for _, left := range []int{0, 7} {
		seed, st := newTestRecorder(t)
		record(t, at(t, seed, st, november), 20)
		operator := at(t, seed, &interruptedStore{Store: st, left: left}, today)
		archive := writeArchive(t, operator, december)
		result, err := operator.RemoveArchived(context.Background(), strings.NewReader(archive), nil)
		if err == nil || result.Removed != left {
			t.Fatalf("RemoveArchived() = %+v, %v", result, err)
		}
		if summary, problems := verify(t, seed, nil); summary.Records != 21-left || summary.Archived != left || problems != nil {
			t.Errorf("after %d: %+v, %q", left, summary, problems)
		}
		if summary, problems := verifyWith(t, seed, archive); summary.Records != 21 || summary.Archived != 0 || problems != nil {
			t.Errorf("after %d, with the archive: %+v, %q", left, summary, problems)
		}
		if result := removeArchived(t, at(t, seed, st, today), archive); result.Removed != 20-left {
			t.Errorf("the second try removed %d records", result.Removed)
		}
		if summary, problems := verifyWith(t, seed, archive); summary.Records != 22 || summary.Archived != 0 || problems != nil {
			t.Errorf("after the second try: %+v, %q", summary, problems)
		}
	}
}

func TestDamagedArchiveRemovesNothing(t *testing.T) {
	t.Parallel()
	seed, st := newTestRecorder(t)
	record(t, at(t, seed, st, november), 5)
	operator := at(t, seed, st, today)
	archive := writeArchive(t, operator, december)
	lines := strings.SplitAfter(archive, "\n")

	for name, damaged := range map[string]string{
		"empty":                archive[:0],
		"no end line":          strings.Join(lines[:6], ""),
		"cut in a line":        archive[:len(archive)/2],
		"a line is missing":    strings.Join(slices.Delete(slices.Clone(lines), 2, 3), ""),
		"no start line":        strings.Join(lines[1:], ""),
		"another file":         `{"level":"INFO","msg":"audit"}` + "\n",
		"no JSON":              "hello\n",
		"a newer version":      strings.Replace(archive, `"version":1`, `"version":2`, 1),
		"second one is broken": archive + strings.Join(lines[:4], ""),
	} {
		if result, err := operator.RemoveArchived(context.Background(), strings.NewReader(damaged), nil); err == nil || result.Removed != 0 {
			t.Errorf("%s: RemoveArchived() = %+v, %v", name, result, err)
		}
	}
	if summary, problems := verify(t, operator, nil); summary != (Summary{Records: 5, Chains: 1}) || problems != nil {
		t.Errorf("something changed: %+v, %q", summary, problems)
	}
}

func TestArchiveNeedsTheRightKey(t *testing.T) {
	t.Parallel()
	seed, st := newTestRecorder(t)
	record(t, at(t, seed, st, november), 5)
	archive := writeArchive(t, at(t, seed, st, today), december)

	wrapper, err := envelope.NewAESGCMKeyWrapper(mustWrapper(t).KeyID(), bytes.Repeat([]byte{9}, envelope.DEKSize))
	if err != nil {
		t.Fatal(err)
	}
	encryptor, err := envelope.NewEncryptor(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := NewRecorder(st, encryptor)
	if err != nil {
		t.Fatal(err)
	}
	unreadable := 0
	result, err := stranger.RemoveArchived(context.Background(), strings.NewReader(archive), func(string, error) { unreadable++ })
	if err != nil || result.Removed != 0 || unreadable != 5 {
		t.Errorf("RemoveArchived() = %+v, %v, %d unreadable", result, err, unreadable)
	}
	if summary, _ := verify(t, seed, nil); summary.Records != 5 {
		t.Errorf("%d records are left, want 5", summary.Records)
	}
}

// TestArchiveHidesNoDeletion plays an administrator of the database without the key.
func TestArchiveHidesNoDeletion(t *testing.T) {
	t.Parallel()
	remove := func(t *testing.T, st *memory.Store, match func(store.AuditEvent) bool) {
		t.Helper()
		var copies []store.AuditCopy
		if err := st.ListAuditChains(context.Background(), func(event store.AuditEvent) error {
			if match(event) {
				copies = append(copies, store.AuditCopy{EventID: event.EventID, Digest: event.Digest()})
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if removed, err := st.RemoveAuditEvents(context.Background(), copies); err != nil || removed == 0 {
			t.Fatalf("removed %d, %v", removed, err)
		}
	}
	for _, test := range []struct {
		name          string
		before, after func(store.AuditEvent) bool // deletes these before or after the archive
		want          string
	}{
		{"a gap in the archived month", func(e store.AuditEvent) bool { return e.Position == 4 }, nil, "record 4 is missing"},
		{"a gap after it", nil, func(e store.AuditEvent) bool { return e.Position == 12 }, "record 12 is missing"},
		{"the record about the archive", nil, func(e store.AuditEvent) bool { return e.EventType == archivedEvent }, "records 1 to 10 are missing"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			seed, st := newTestRecorder(t)
			gateway := at(t, seed, st, november)
			record(t, gateway, 10)
			gateway.now = func() time.Time { return today }
			record(t, gateway, 5)
			if test.before != nil {
				remove(t, st, test.before)
			}
			operator := at(t, seed, st, today)
			archive := writeArchive(t, operator, december)
			removeArchived(t, operator, archive)
			if test.after != nil {
				remove(t, st, test.after)
			}
			if _, problems := verify(t, seed, nil); len(problems) != 1 || !strings.HasSuffix(problems[0], test.want) {
				t.Errorf("problems = %q, want %q", problems, test.want)
			}
		})
	}
}

// TestArchiveKeepsWhatOthersSaw cuts off the end of a chain. Only the first record
// of another gateway shows that, and this one is in the archive.
func TestArchiveKeepsWhatOthersSaw(t *testing.T) {
	t.Parallel()
	seed, st := newTestRecorder(t)
	first := at(t, seed, st, november)
	record(t, first, 10)
	record(t, at(t, seed, st, november.Add(time.Hour)), 1)
	operator := at(t, seed, st, today)
	if err := st.ListAuditChains(context.Background(), func(event store.AuditEvent) error {
		if event.Position < 9 {
			return nil
		}
		_, err := st.RemoveAuditEvents(context.Background(), []store.AuditCopy{{EventID: event.EventID, Digest: event.Digest()}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	removeArchived(t, operator, writeArchive(t, operator, december))
	if _, problems := verify(t, operator, nil); len(problems) != 1 || !strings.HasSuffix(problems[0], "records 9 to 10 are missing") {
		t.Errorf("problems = %q", problems)
	}
}

func TestChangedCopyStays(t *testing.T) {
	t.Parallel()
	seed, st := newTestRecorder(t)
	record(t, at(t, seed, st, november), 3)
	operator := at(t, seed, st, today)
	archive := writeArchive(t, operator, december)

	// Another database, in which one of the records has another content.
	other := memory.New()
	if err := st.ListAuditChains(context.Background(), func(event store.AuditEvent) error {
		if event.Position == 2 {
			event.Ciphertext[0]++
		}
		return other.AppendAuditEvents(context.Background(), event)
	}); err != nil {
		t.Fatal(err)
	}
	if result := removeArchived(t, at(t, seed, other, today), archive); result != (Removed{Records: 3, Removed: 2}) {
		t.Errorf("RemoveArchived() = %+v", result)
	}
	if _, problems := verify(t, at(t, seed, other, today), nil); len(problems) != 1 {
		t.Errorf("problems = %q, want the changed record", problems)
	}
}

func TestArchiveKeepsNewRecords(t *testing.T) {
	t.Parallel()
	recorder, _ := newTestRecorder(t)
	if _, err := recorder.WriteArchive(context.Background(), &bytes.Buffer{}, recorder.now()); err == nil {
		t.Error("WriteArchive() takes records that gateways are writing right now")
	}
}

// TestArchiveAfterTheClockWentBack has a newer record in front of an older one.
func TestArchiveAfterTheClockWentBack(t *testing.T) {
	t.Parallel()
	seed, st := newTestRecorder(t)
	clock := november
	gateway := at(t, seed, st, clock)
	gateway.now = func() time.Time { return clock }
	record(t, gateway, 2)
	clock = december.Add(time.Minute)
	record(t, gateway, 1)
	clock = december.Add(-time.Minute)
	record(t, gateway, 1)
	operator := at(t, seed, st, today)
	if result := removeArchived(t, operator, writeArchive(t, operator, december)); result.Removed != 2 {
		t.Errorf("removed %d records, want the 2 before the jump", result.Removed)
	}
	if summary, problems := verify(t, operator, nil); summary.Archived != 2 || problems != nil {
		t.Errorf("%+v, %q", summary, problems)
	}
}
