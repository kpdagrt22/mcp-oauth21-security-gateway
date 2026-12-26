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
}

// Verify checks that every record is there and unchanged. It passes each problem
// to report. The database alone cannot show that the newest records are gone,
// so logged can have the last position of each chain from ReadLog.
func (r *Recorder) Verify(ctx context.Context, logged map[string]int64, report func(problem string)) (Summary, error) {
	var summary Summary
	ends := map[string]int64{}
	expected := maps.Clone(logged)
	if expected == nil {
		expected = map[string]int64{}
	}
	err := r.store.ListAuditChains(ctx, func(event store.AuditEvent) error {
		summary.Records++
		_, record, err := r.open(ctx, event)
		if err != nil {
			report(fmt.Sprintf("record %s: %v", event.EventID, err))
		}
		if event.Chain == "" {
			if err == nil {
				summary.Unprotected++
			}
			return nil
		}
		if last := ends[event.Chain]; event.Position != last+1 {
			report(missing(event.Chain, last+1, event.Position-1))
		}
		ends[event.Chain] = event.Position
		for chain, position := range record.OtherChains {
			expected[chain] = max(expected[chain], position)
		}
		return nil
	})
	if err != nil {
		return summary, err
	}
	summary.Chains = len(ends)
	for _, chain := range slices.Sorted(maps.Keys(expected)) {
		if ends[chain] < expected[chain] {
			report(missing(chain, ends[chain]+1, expected[chain]))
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
