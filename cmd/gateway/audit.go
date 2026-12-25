package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/signal"
	"syscall"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/postgres"
)

const auditUsage = `Usage: mcp-gateway audit [options]

Prints the audit trail as JSON, one record per line, oldest first. It needs
GATEWAY_DATABASE_URL and GATEWAY_TRACE_KEK, and GATEWAY_TRACE_KEY_ID if the
gateway uses it.

Options:
`

// auditCommand decrypts and prints audit records. It only reads from the
// database.
func auditCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("audit", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprint(stderr, auditUsage)
		flags.PrintDefaults()
	}
	var filter store.AuditFilter
	now := time.Now()
	flags.Func("since", "only records from this `time` on: a duration such as 24h, or 2026-12-31T00:00:00Z", timeFlag(&filter.Since, now))
	flags.Func("until", "only records before this `time`, in the same formats", timeFlag(&filter.Until, now))
	flags.StringVar(&filter.AgentID, "agent", "", "only records of this `agent`")
	flags.StringVar(&filter.EventType, "type", "", "only records of this `type`, for example mcp.tool.denied")
	tool := flags.String("tool", "", "only calls of this `tool`")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	if cfg.DatabaseURL == "" || cfg.TraceKEK == "" {
		return errors.New("GATEWAY_DATABASE_URL and GATEWAY_TRACE_KEK are required")
	}
	kek, err := decodeBase64Key(cfg.TraceKEK)
	if err != nil {
		return fmt.Errorf("decode GATEWAY_TRACE_KEK: %w", err)
	}
	encryptor, err := newTraceEncryptor(cfg.TraceKeyID, kek)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	persistence, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("open PostgreSQL store: %w", err)
	}
	defer persistence.Close()
	recorder, err := audit.NewRecorder(persistence, encryptor)
	if err != nil {
		return err
	}

	out := bufio.NewWriter(stdout)
	problems := 0
	err = recorder.Export(ctx, out, filter, *tool, func(eventID string, err error) {
		problems++
		_, _ = fmt.Fprintf(stderr, "record %s: %v\n", eventID, err)
	})
	if err := errors.Join(err, out.Flush()); err != nil {
		return err
	}
	if problems > 0 {
		return fmt.Errorf("%d records have problems, see above", problems)
	}
	return nil
}

// timeFlag accepts a point in time, or a duration that counts back from now.
func timeFlag(target *time.Time, now time.Time) func(string) error {
	return func(value string) error {
		if ago, err := time.ParseDuration(value); err == nil {
			*target = now.Add(-ago)
			return nil
		}
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return errors.New("use a duration such as 24h, or a time such as 2026-12-31T00:00:00Z")
		}
		*target = parsed
		return nil
	}
}

func newTraceEncryptor(keyID string, kek []byte) (*envelope.Encryptor, error) {
	keyWrapper, err := envelope.NewAESGCMKeyWrapper(keyID, kek)
	if err != nil {
		return nil, fmt.Errorf("initialize trace key wrapper: %w", err)
	}
	encryptor, err := envelope.NewEncryptor(keyWrapper)
	if err != nil {
		return nil, fmt.Errorf("initialize trace encryptor: %w", err)
	}
	return encryptor, nil
}
