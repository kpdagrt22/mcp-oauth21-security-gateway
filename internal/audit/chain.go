package audit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const (
	// maxChains is how many records a gateway writes at the same time.
	maxChains = 4
	// otherChainsPeriod is how far back a new gateway looks for other chains.
	otherChainsPeriod = 30 * 24 * time.Hour
)

// chain is a series of records that one gateway writes one after the other,
// numbered from 1. The number is part of the encrypted content. If somebody
// deletes a record, there is a gap that nobody can close without the key.
type chain struct {
	id   string
	last int64
}

// chains hands out a chain to each record that is being written. Several
// gateways need no coordination, because each one has its own chains.
type chains struct {
	slots chan struct{} // holds a value for each record that is being written

	mu      sync.Mutex
	idle    []*chain
	started bool // the first record is stored
}

// appendToChain calls write with the next position in a chain, and returns what
// write returns.
func (r *Recorder) appendToChain(ctx context.Context, write func(chain string, position int64, otherChains map[string]int64) (store.AuditEvent, error)) (store.AuditEvent, error) {
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-ctx.Done():
		return store.AuditEvent{}, fmt.Errorf("audit: wait for other records: %w", ctx.Err())
	}

	current, started, err := r.takeChain()
	if err != nil {
		return store.AuditEvent{}, err
	}
	// The end of a chain has no gap if somebody cuts it off. So the first record
	// of each gateway says how long the other chains are.
	var otherChains map[string]int64
	if !started {
		if otherChains, err = r.store.AuditChainEnds(ctx, r.now().Add(-otherChainsPeriod)); err != nil {
			r.telemetry.AuditOperation("persist", "error")
			return store.AuditEvent{}, fmt.Errorf("audit: read the other chains: %w", err)
		}
	}
	event, err := write(current.id, current.last+1, otherChains)
	if err != nil {
		// The database may have stored the record all the same. The position is not
		// free then, so this chain ends here and the next record starts a new one.
		return event, err
	}
	current.last++
	r.mu.Lock()
	r.idle = append(r.idle, current)
	r.started = true
	r.mu.Unlock()
	return event, nil
}

// takeChain prefers the chain that was used last, so that a quiet gateway has
// only one.
func (r *Recorder) takeChain() (current *chain, started bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if last := len(r.idle) - 1; last >= 0 {
		current = r.idle[last]
		r.idle = r.idle[:last]
		return current, r.started, nil
	}
	id, err := store.NewID()
	if err != nil {
		return nil, false, fmt.Errorf("audit: start a chain: %w", err)
	}
	return &chain{id: id}, r.started, nil
}
