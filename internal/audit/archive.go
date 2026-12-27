package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const (
	// archivedEvent is the type of the record that says which records are in an
	// archive. It is encrypted like every record, so nobody without the key can
	// hide a deleted record behind it.
	archivedEvent = "audit.archived"
	// archiveAgent stands in the agent field of these records.
	archiveAgent = "gateway"

	archiveName    = "mcp-gateway-audit"
	archiveVersion = 1
	// minArchiveAge leaves time for records that gateways are writing right now, and
	// for clocks that differ.
	minArchiveAge = time.Hour
	// removeBatch is how many records are deleted at once. Gateways cannot write in
	// this moment, so it has to be short.
	removeBatch = 500
)

// An archive has one JSON object per line: a first line, the records as they are in
// the database, so still encrypted, and an end line. Without the end line, a part is
// missing. A file can contain several archives, one after the other.
type archiveStart struct {
	Archive string    `json:"archive"`
	Version int       `json:"version"`
	Before  time.Time `json:"before"`
}

type archiveEnd struct {
	Records int    `json:"records"`
	SHA256  string `json:"sha256"` // of all lines before this one
}

type archivedRecord struct {
	EventID    string    `json:"event_id"`
	AgentID    string    `json:"agent_id"`
	EventType  string    `json:"event_type"`
	OccurredAt time.Time `json:"occurred_at"`
	KeyID      string    `json:"key_id"`
	WrappedDEK []byte    `json:"wrapped_dek"`
	Nonce      []byte    `json:"nonce"`
	Ciphertext []byte    `json:"ciphertext"`
	Chain      string    `json:"chain,omitempty"`
	Position   int64     `json:"position,omitempty"`
}

// archivedTrace is the trace of an archivedEvent. It repeats what the ones before it
// said, so that only the newest one has to stay in the database.
type archivedTrace struct {
	SHA256  []string         `json:"sha256,omitempty"`
	Records int              `json:"records"`
	Chains  map[string]spans `json:"chains"`
	// Until is the time of the newest archived record.
	Until time.Time `json:"until,omitzero"`
	// OtherChains is what the archived records say about the ends of chains.
	OtherChains map[string]int64 `json:"other_chains,omitempty"`
}

func (t *archivedTrace) add(other archivedTrace) {
	if t.Chains == nil {
		t.Chains, t.OtherChains = map[string]spans{}, map[string]int64{}
	}
	for chain, archived := range other.Chains {
		for _, span := range archived {
			t.Chains[chain] = t.Chains[chain].add(span[0], span[1])
		}
	}
	t.addEnds(other.OtherChains)
	t.addTime(other.Until)
}

func (t *archivedTrace) addTime(occurredAt time.Time) {
	if occurredAt.After(t.Until) {
		t.Until = occurredAt
	}
}

func (t *archivedTrace) addEnds(ends map[string]int64) {
	for chain, position := range ends {
		t.OtherChains[chain] = max(t.OtherChains[chain], position)
	}
}

// WriteArchive writes the records from before the given time to w, and returns how
// many. They stay in the database.
func (r *Recorder) WriteArchive(ctx context.Context, w io.Writer, before time.Time) (int, error) {
	if before.After(r.now().Add(-minArchiveAge)) {
		return 0, fmt.Errorf("audit: only records that are older than %s can be archived", minArchiveAge)
	}
	digest := sha256.New()
	lines := json.NewEncoder(io.MultiWriter(w, digest))
	if err := lines.Encode(archiveStart{Archive: archiveName, Version: archiveVersion, Before: before.UTC()}); err != nil {
		return 0, fmt.Errorf("audit: write archive: %w", err)
	}
	records := 0
	if err := r.store.ListOldAuditEvents(ctx, before, func(event store.AuditEvent) error {
		records++
		if err := lines.Encode(archivedRecord(event)); err != nil {
			return fmt.Errorf("audit: write archive: %w", err)
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if err := lines.Encode(archiveEnd{Records: records, SHA256: hex.EncodeToString(digest.Sum(nil))}); err != nil {
		return 0, fmt.Errorf("audit: write archive: %w", err)
	}
	return records, nil
}

// readArchives calls visit for each record, and returns the checksums of the
// archives. If one is not complete, it returns an error, but only after the visits.
func readArchives(ctx context.Context, file io.Reader, visit func(store.AuditEvent) error) ([]string, error) {
	var checksums []string
	var digest hash.Hash // nil outside of an archive
	records := 0
	reader := bufio.NewReader(file)
	for number := 1; ; number++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line, err := reader.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("audit: read archive: %w", err)
		}
		if len(bytes.TrimSpace(line)) == 0 && err != nil {
			break
		}
		var content struct {
			archiveStart
			archivedRecord
			archiveEnd
		}
		if err := json.Unmarshal(line, &content); err != nil {
			return nil, fmt.Errorf("audit: line %d of the archive is damaged: %w", number, err)
		}
		switch {
		case digest == nil:
			if content.Archive != archiveName || content.Version != archiveVersion {
				return nil, fmt.Errorf("audit: line %d is not the start of an archive of this version", number)
			}
			digest, records = sha256.New(), 0
		case content.SHA256 != "":
			if sum := hex.EncodeToString(digest.Sum(nil)); content.SHA256 != sum || content.Records != records {
				return nil, fmt.Errorf("audit: the archive that ends in line %d is not complete or was changed", number)
			}
			checksums = append(checksums, content.SHA256)
			digest = nil
			continue
		case content.EventID == "":
			return nil, fmt.Errorf("audit: line %d of the archive is not a record", number)
		default:
			records++
			if err := visit(store.AuditEvent(content.archivedRecord)); err != nil {
				return nil, err
			}
		}
		_, _ = digest.Write(line)
	}
	if digest != nil {
		return nil, errors.New("audit: the archive is not complete: its last line is missing")
	}
	if len(checksums) == 0 {
		return nil, errors.New("audit: the archive is empty")
	}
	return checksums, nil
}

// Removed says what RemoveArchived did.
type Removed struct {
	Records int // in the archive
	Removed int // from the database
}

// RemoveArchived deletes the records in the archive from the database. It does
// nothing if the archive is not complete. It keeps a record if it cannot read the
// archived copy, or if that copy is not the same, and passes the first to report.
// After an interruption, call it again.
func (r *Recorder) RemoveArchived(ctx context.Context, archive io.Reader, report func(eventID string, err error)) (Removed, error) {
	var copies []store.AuditCopy
	var trace archivedTrace
	trace.add(archivedTrace{})
	checksums, err := readArchives(ctx, archive, func(event store.AuditEvent) error {
		trace.Records++
		_, record, err := r.open(ctx, event)
		if err != nil && !errors.Is(err, ErrAltered) {
			report(event.EventID, err)
			return nil
		}
		copies = append(copies, store.AuditCopy{EventID: event.EventID, Digest: event.Digest()})
		// What the content says counts, because somebody could have changed the columns.
		if record.Chain != "" {
			trace.Chains[record.Chain] = trace.Chains[record.Chain].add(record.Position, record.Position)
		}
		trace.addEnds(record.OtherChains)
		trace.addTime(record.OccurredAt)
		if record.EventType == archivedEvent {
			return trace.addRecord(record)
		}
		return nil
	})
	result := Removed{Records: trace.Records}
	if err != nil || len(copies) == 0 {
		return result, err
	}

	// First the record, then the deletion. The other way round, an interruption would
	// look as if somebody had deleted the records.
	trace.SHA256 = checksums
	if err := r.store.ListAuditEvents(ctx, store.AuditFilter{EventType: archivedEvent}, func(event store.AuditEvent) error {
		_, record, err := r.open(ctx, event)
		if err != nil {
			report(event.EventID, err)
			return nil
		}
		return trace.addRecord(record)
	}); err != nil {
		return result, err
	}
	if err := r.Record(ctx, archivedEvent, archiveAgent, trace); err != nil {
		return result, err
	}
	for start := 0; start < len(copies); start += removeBatch {
		removed, err := r.store.RemoveAuditEvents(ctx, copies[start:min(start+removeBatch, len(copies))])
		result.Removed += removed
		if err != nil {
			return result, err
		}
	}
	return result, nil
}

// addRecord adds what an archivedEvent says.
func (t *archivedTrace) addRecord(record storedRecord) error {
	var earlier archivedTrace
	if err := json.Unmarshal(record.Trace, &earlier); err != nil {
		return fmt.Errorf("audit: decode a record of the type %s: %w", archivedEvent, err)
	}
	t.add(earlier)
	return nil
}

// ExportArchive does the same as Export, for the records in an archive.
func (r *Recorder) ExportArchive(ctx context.Context, archive io.Reader, w io.Writer, filter store.AuditFilter, tool string, report func(eventID string, err error)) error {
	export := r.exporter(ctx, w, tool, report)
	_, err := readArchives(ctx, archive, func(event store.AuditEvent) error {
		if !filter.Matches(event) {
			return nil
		}
		return export(event)
	})
	return err
}
