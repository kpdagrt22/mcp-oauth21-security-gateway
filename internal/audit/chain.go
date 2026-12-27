package audit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const (
	// maxChains is how often a gateway writes to the database at the same time.
	maxChains = 4
	// maxTogether is how many records can go to the database at once.
	maxTogether = 50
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

// chains writes the records. Several gateways need no coordination, because each one has
// its own chains.
//
// The database waits for its disk each time, and that takes longer than everything else.
// So records that arrive in the meantime go to the database together.
type chains struct {
	mu      sync.Mutex
	waiting []*pending
	writers int
	idle    []*chain
	started bool // the first record is stored
}

// pending is a record that somebody waits for.
type pending struct {
	ctx    context.Context //nolint:containedctx // Each record has its own deadline and span.
	record plaintextRecord
	done   chan struct{}

	event store.AuditEvent // also if the store failed, because the log needs its position
	err   error
}

// add stores a record, and returns when it is stored or has failed.
func (r *Recorder) add(ctx context.Context, record plaintextRecord) (store.AuditEvent, error) {
	p := &pending{ctx: ctx, record: record, done: make(chan struct{})}
	r.mu.Lock()
	r.waiting = append(r.waiting, p)
	if r.writers < maxChains {
		r.writers++
		go r.writeWaiting()
	}
	r.mu.Unlock()
	<-p.done
	return p.event, p.err
}

// writeWaiting writes until no record is waiting.
func (r *Recorder) writeWaiting() {
	for {
		r.mu.Lock()
		count := min(len(r.waiting), maxTogether)
		if count == 0 {
			r.writers--
			r.mu.Unlock()
			return
		}
		together := r.waiting[:count:count]
		r.waiting = r.waiting[count:]
		r.mu.Unlock()

		r.write(together)
		for _, p := range together {
			close(p.done)
		}
	}
}

// write encrypts records and stores them next to each other in one chain. It sets the
// result of each one.
func (r *Recorder) write(together []*pending) {
	fail := func(err error) {
		for _, p := range together {
			if p.err == nil {
				p.err = err
			}
		}
	}
	// The first one waits the longest. The others should not fail with it if there is
	// hardly any time left.
	deadline, _ := together[0].ctx.Deadline()
	if soon := time.Now().Add(minWriteTime); deadline.Before(soon) {
		deadline = soon
	}
	ctx, cancel := context.WithDeadline(context.WithoutCancel(together[0].ctx), deadline)
	defer cancel()

	current, started, err := r.takeChain()
	if err != nil {
		fail(err)
		return
	}
	// The end of a chain has no gap if somebody cuts it off. So the first record
	// of each gateway says how long the other chains are.
	var otherChains map[string]int64
	if !started {
		if otherChains, err = r.store.AuditChainEnds(ctx, r.now().Add(-otherChainsPeriod)); err != nil {
			r.telemetry.AuditOperation("persist", "error")
			fail(fmt.Errorf("audit: read the other chains: %w", err))
			return
		}
	}

	position := current.last
	events := make([]store.AuditEvent, 0, len(together))
	spans := make([]trace.Span, 0, len(together))
	for _, p := range together {
		if p.ctx.Err() != nil {
			p.err = fmt.Errorf("audit: wait for other records: %w", p.ctx.Err())
			continue
		}
		p.record.Chain, p.record.Position, p.record.OtherChains = current.id, position+1, otherChains
		event, err := r.encrypt(p.ctx, p.record)
		if err != nil {
			p.err = err
			continue
		}
		position++
		otherChains = nil
		p.event = event
		events = append(events, event)
		_, span := r.telemetry.Start(p.ctx, "audit.persist", trace.SpanKindInternal)
		spans = append(spans, span)
	}
	if len(events) > 0 {
		err = r.store.AppendAuditEvents(ctx, events...)
	}
	for _, span := range spans {
		outcome := "success"
		if err != nil {
			outcome = "error"
			span.SetStatus(codes.Error, "persist error")
		}
		span.End()
		r.telemetry.AuditOperation("persist", outcome)
	}
	if err != nil {
		// The database may have stored the records all the same. The positions are not
		// free then, so this chain ends here and the next record starts a new one.
		fail(fmt.Errorf("audit: append event: %w", err))
		return
	}
	current.last = position
	r.mu.Lock()
	r.idle = append(r.idle, current)
	r.started = r.started || len(events) > 0
	r.mu.Unlock()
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
