package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// Summary counts what Verify saw.
type Summary struct {
	Records     int
	Chains      int
	Unprotected int // records from before version 0.3.0, without a position
	Archived    int // records that are only in an archive, and not in the given one
	OlderKey    int // readable records that were encrypted with another key than the current one
}

// Verify checks that every record is there and unchanged. It passes each problem
// to report. The database alone cannot show that the newest records are gone,
// so logged can have the last position of each chain from ReadLog. With an
// archive, it also checks the records in there. Without, it only counts them.
func (r *Recorder) Verify(ctx context.Context, logged map[string]int64, archive io.Reader, report func(problem string)) (Summary, error) {
	var summary Summary
	found := map[string]spans{}
	var archived archivedTrace
	archived.add(archivedTrace{OtherChains: logged})
	check := func(event store.AuditEvent) error {
		// Between the archive and the deletion, a record is in both places.
		if event.Chain != "" && found[event.Chain].has(event.Position) {
			return nil
		}
		summary.Records++
		_, record, err := r.open(ctx, event)
		if err != nil {
			report(fmt.Sprintf("record %s: %v", event.EventID, err))
		} else if event.KeyID != r.encryptor.KeyID() {
			summary.OlderKey++
		}
		if event.Chain == "" {
			if err == nil {
				summary.Unprotected++
			}
			return nil
		}
		found[event.Chain] = found[event.Chain].add(event.Position, event.Position)
		archived.addEnds(record.OtherChains)
		if err == nil && record.EventType == archivedEvent {
			return archived.addRecord(record)
		}
		return nil
	}
	// First the database, or the copies would hide a record that somebody changed there.
	if err := r.store.ListAuditChains(ctx, check); err != nil {
		return summary, err
	}
	if archive != nil {
		if _, err := readArchives(ctx, archive, check); err != nil {
			return summary, err
		}
	}
	summary.Chains = len(found)

	ends := archived.OtherChains
	for chain, positions := range found {
		ends[chain] = max(ends[chain], positions.last())
	}
	for chain, positions := range archived.Chains {
		ends[chain] = max(ends[chain], positions.last())
	}
	for _, chain := range slices.Sorted(maps.Keys(ends)) {
		for _, gap := range found[chain].gaps(1, ends[chain]) {
			lost := archived.Chains[chain].gaps(gap[0], gap[1])
			summary.Archived += int(gap[1] - gap[0] + 1 - lost.count())
			for _, span := range lost {
				report(missing(chain, span[0], span[1]))
			}
		}
	}
	return summary, nil
}

func missing(chain string, first, last int64) string {
	if first == last {
		return fmt.Sprintf("chain %s: record %d is missing", chain, first)
	}
	return fmt.Sprintf("chain %s: records %d to %d are missing", chain, first, last)
}

// ReadLog returns the last position of each chain in the audit lines of a
// gateway log. It skips other lines, and anything before the JSON in a line.
func ReadLog(log io.Reader) (map[string]int64, error) {
	ends := map[string]int64{}
	reader := bufio.NewReader(log)
	for {
		line, err := reader.ReadBytes('\n')
		if start := bytes.IndexByte(line, '{'); start >= 0 {
			var entry struct {
				Message  string `json:"msg"`
				Chain    string `json:"chain"`
				Position int64  `json:"position"`
			}
			if json.Unmarshal(line[start:], &entry) == nil && entry.Message == "audit" && entry.Chain != "" {
				ends[entry.Chain] = max(ends[entry.Chain], entry.Position)
			}
		}
		if errors.Is(err, io.EOF) {
			return ends, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read log: %w", err)
		}
	}
}
