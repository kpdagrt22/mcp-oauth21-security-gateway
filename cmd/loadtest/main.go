// Command loadtest measures what the gateway costs: it calls the same tool of an MCP server
// directly and through one or more gateways, and prints how long that takes. It fails if a
// call fails, if an audit record is missing, or if the last gateway is much slower than the
// first one. See docs/performance.md
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/devagent"
)

const (
	tool      = "tickets.read"
	arguments = `{"tenant":"acme-dev","ticket":"T-1042","customer":{"email":"carol@example.com"},"internal_notes":"called twice"}`
	sessions  = 8 // each caller uses one of them
	warmUp    = 2 * time.Second
)

// target is where the calls go: a gateway, or the MCP server itself if there is no database.
type target struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Database string `json:"database"`

	agent  *devagent.Agent
	tokens []string
	calls  int // all of them, also those of the warm-up
}

// result has the time of each call.
type result struct {
	took    []time.Duration
	elapsed time.Duration
}

type settings struct {
	targets []*target
	callers []int
	rounds  int
	round   time.Duration
	// maxSlowdown is how many times slower the last gateway may be than the first one.
	maxSlowdown float64
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "load test failed:", err)
		stop()
		os.Exit(1)
	}
}

func readSettings() (settings, error) {
	s := settings{callers: []int{1, 32}}
	if err := json.Unmarshal([]byte(os.Getenv("LOADTEST_TARGETS")), &s.targets); err != nil {
		return s, fmt.Errorf("LOADTEST_TARGETS: %w", err)
	}
	if len(s.targets) < 2 || s.targets[0].Database != "" {
		return s, errors.New("LOADTEST_TARGETS needs the MCP server first, without a database, and then the gateways")
	}
	for _, target := range s.targets[1:] {
		if target.Database == "" {
			return s, fmt.Errorf("LOADTEST_TARGETS: %s has no database", target.Name)
		}
	}
	var errs [3]error
	s.rounds, errs[0] = strconv.Atoi(os.Getenv("LOADTEST_ROUNDS"))
	s.round, errs[1] = time.ParseDuration(os.Getenv("LOADTEST_ROUND"))
	s.maxSlowdown, errs[2] = strconv.ParseFloat(os.Getenv("LOADTEST_MAX_SLOWDOWN"), 64)
	if err := errors.Join(errs[:]...); err != nil || s.rounds < 1 || s.round <= 0 {
		return s, fmt.Errorf("LOADTEST_ROUNDS, LOADTEST_ROUND and LOADTEST_MAX_SLOWDOWN must be a number, a duration and a number: %w", err)
	}
	return s, nil
}

func run(ctx context.Context) error {
	s, err := readSettings()
	if err != nil {
		return err
	}
	for _, target := range s.targets {
		if err := target.prepare(ctx, slices.Max(s.callers)); err != nil {
			return fmt.Errorf("%s: %w", target.Name, err)
		}
	}

	var problems []error
	for _, callers := range s.callers {
		results := make([]result, len(s.targets))
		for round := range s.rounds {
			// In turns, and each time in another order, so that something else on this
			// computer slows down all of them.
			for i := range s.targets {
				i = (i + round) % len(s.targets)
				one, err := s.targets[i].measure(ctx, callers, s.round)
				if err != nil {
					return fmt.Errorf("%s: %w", s.targets[i].Name, err)
				}
				results[i].took = append(results[i].took, one.took...)
				results[i].elapsed += one.elapsed
			}
		}
		for i := range results {
			slices.Sort(results[i].took)
		}
		print(s.targets, results, callers)
		problems = append(problems, compare(s, results, callers))
	}
	for _, target := range s.targets[1:] {
		if err := target.checkRecords(ctx); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", target.Name, err))
		}
	}
	return errors.Join(problems...)
}

// prepare signs in and warms up.
func (t *target) prepare(ctx context.Context, callers int) error {
	if t.Database == "" {
		t.agent = devagent.New(t.URL, "", "", callers)
		t.tokens = []string{""}
	} else {
		t.agent = devagent.New(t.URL, os.Getenv("LOADTEST_USERNAME"), os.Getenv("LOADTEST_PASSWORD"), callers)
		ready, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if err := t.agent.Prepare(ready, t.Database); err != nil {
			return err
		}
		for range sessions {
			tokens, status, err := t.agent.SignIn(ctx, t.agent.Password)
			if err != nil {
				return err
			}
			if status != http.StatusOK {
				return fmt.Errorf("sign-in returned HTTP %d", status)
			}
			t.tokens = append(t.tokens, tokens.Access)
		}
	}
	_, err := t.measure(ctx, callers, warmUp)
	return err
}

// measure lets this many callers make one call after the other.
func (t *target) measure(ctx context.Context, callers int, duration time.Duration) (result, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		group sync.WaitGroup
		took  = make([][]time.Duration, callers)
		errs  = make([]error, callers)
		start = time.Now()
	)
	for i := range callers {
		group.Go(func() {
			for time.Since(start) < duration {
				before := time.Now()
				status, body, err := t.agent.CallTool(ctx, t.tokens[i%len(t.tokens)], tool, arguments)
				after := time.Since(before)
				if err == nil && (status != http.StatusOK || !bytes.Contains(body, []byte(`"result":{"content"`))) {
					err = fmt.Errorf("a call returned HTTP %d: %.300s", status, body)
				}
				if err != nil {
					errs[i] = err
					cancel()
					return
				}
				took[i] = append(took[i], after)
			}
		})
	}
	group.Wait()
	one := result{took: slices.Concat(took...), elapsed: time.Since(start)}
	t.calls += len(one.took)
	for _, err := range errs {
		if err != nil && !errors.Is(err, context.Canceled) {
			return one, err
		}
	}
	return one, ctx.Err()
}

// checkRecords makes sure that the gateway did all of its work.
func (t *target) checkRecords(ctx context.Context) error {
	db, err := pgx.Connect(ctx, t.Database)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close(ctx) }()
	var records int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'mcp.tool.completed'`).Scan(&records); err != nil {
		return err
	}
	if records != t.calls {
		return fmt.Errorf("%d calls, but %d audit records", t.calls, records)
	}
	fmt.Printf("%s: each of the %d calls has an audit record.\n", t.Name, records)
	return nil
}

// at returns the time that this share of the calls did not exceed.
func (r result) at(share float64) time.Duration {
	return r.took[min(len(r.took)-1, int(share*float64(len(r.took))))]
}

func (r result) perSecond() float64 { return float64(len(r.took)) / r.elapsed.Seconds() }

func print(targets []*target, results []result, callers int) {
	who := "One caller"
	if callers > 1 {
		who = fmt.Sprintf("%d callers at the same time", callers)
	}
	fmt.Printf("\n**%s**\n\n| | Median | 95%% of calls | 99%% of calls | Calls per second |\n| --- | --- | --- | --- | --- |\n", who)
	for i, target := range targets {
		r := results[i]
		fmt.Printf("| %s | %s | %s | %s | %.0f |\n", target.Name, ms(r.at(0.5)), ms(r.at(0.95)), ms(r.at(0.99)), r.perSecond())
	}
	fmt.Println()
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.2f ms", float64(d)/float64(time.Millisecond))
}

// compare reports whether the last gateway is much slower than the first one. The other
// numbers vary too much from run to run.
func compare(s settings, results []result, callers int) error {
	first, last := results[1], results[len(results)-1]
	slower := float64(last.at(0.5)) / float64(first.at(0.5))
	if len(results) < 3 || slower <= s.maxSlowdown {
		return nil
	}
	return fmt.Errorf("with %d callers, a call through %q takes %.1f times as long as through %q; the limit is %.1f",
		callers, s.targets[len(results)-1].Name, slower, s.targets[1].Name, s.maxSlowdown)
}
