package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"syscall"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/awskms"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/postgres"
)

const auditUsage = `Usage: mcp-gateway audit [options]

Prints the audit trail as JSON, one record per line, oldest first. With
-verify, it checks instead that no record is missing or changed. It needs
GATEWAY_DATABASE_URL and the settings of the audit key, GATEWAY_TRACE_*.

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
	verify := flags.Bool("verify", false, "check that no record is missing or changed")
	logPath := flags.String("log", "", "with -verify: also check that the records in this gateway log `file` exist, - for standard input")
	archivePath := flags.String("archive", "", "read the records in this `file` of \"mcp-gateway archive\" instead of the database, - for standard input; with -verify: check both")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *verify && (filter != (store.AuditFilter{}) || *tool != "") {
		return errors.New("-verify checks all records, so it cannot be combined with a filter")
	}
	if *logPath != "" && !*verify {
		return errors.New("-log needs -verify")
	}
	if *logPath == "-" && *archivePath == "-" {
		return errors.New("only one of -log and -archive can be standard input")
	}
	var logged map[string]int64
	if *logPath != "" {
		// First the log and then the database, which has at least the same records.
		var err error
		if logged, err = readAuditLog(*logPath); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var archive io.Reader
	if *archivePath != "" {
		file, err := openInput(*archivePath)
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		archive = file
	}
	var recorder *audit.Recorder
	var err error
	if archive != nil && !*verify {
		// An auditor with the file and the key needs no access to the database.
		recorder, err = openArchive(ctx)
	} else {
		var persistence *postgres.Store
		if persistence, recorder, err = openAuditTrail(ctx, nil); err == nil {
			defer persistence.Close()
		}
	}
	if err != nil {
		return err
	}

	if *verify {
		return verifyAudit(ctx, recorder, logged, archive, stdout, stderr)
	}
	out := bufio.NewWriter(stdout)
	problems := 0
	report := func(eventID string, err error) {
		problems++
		_, _ = fmt.Fprintf(stderr, "record %s: %v\n", eventID, err)
	}
	if archive != nil {
		err = recorder.ExportArchive(ctx, archive, out, filter, *tool, report)
	} else {
		err = recorder.Export(ctx, out, filter, *tool, report)
	}
	if err := errors.Join(err, out.Flush()); err != nil {
		return err
	}
	if problems > 0 {
		return fmt.Errorf("%d records have problems, see above", problems)
	}
	return nil
}

// openAuditTrail connects a command to the database and the audit trail of the
// gateway. The logger gets a line for each new record.
func openAuditTrail(ctx context.Context, logger *slog.Logger) (*postgres.Store, *audit.Recorder, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("load configuration: %w", err)
	}
	if cfg.DatabaseURL == "" || !hasTraceKey(cfg) {
		return nil, nil, errors.New("GATEWAY_DATABASE_URL and an audit key (GATEWAY_TRACE_KEK or GATEWAY_TRACE_KMS_KEY) are required")
	}
	encryptor, err := openTraceEncryptor(ctx, cfg, logger)
	if err != nil {
		return nil, nil, err
	}
	persistence, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, fmt.Errorf("open PostgreSQL store: %w", err)
	}
	recorder, err := audit.NewRecorder(persistence, encryptor, audit.WithLogger(logger))
	if err != nil {
		persistence.Close()
		return nil, nil, err
	}
	return persistence, recorder, nil
}

// openArchive returns an audit trail that can only read archives.
func openArchive(ctx context.Context) (*audit.Recorder, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("load configuration: %w", err)
	}
	if !hasTraceKey(cfg) {
		return nil, errors.New("an audit key (GATEWAY_TRACE_KEK or GATEWAY_TRACE_KMS_KEY) is required")
	}
	encryptor, err := openTraceEncryptor(ctx, cfg, nil)
	if err != nil {
		return nil, err
	}
	return audit.NewRecorder(memory.New(), encryptor)
}

func hasTraceKey(cfg config.Config) bool {
	return cfg.TraceKEK != "" || cfg.TraceKMSKey != ""
}

func openTraceEncryptor(ctx context.Context, cfg config.Config, logger *slog.Logger) (*envelope.Encryptor, error) {
	key, err := newTraceKey(ctx, cfg.TraceKeyID, cfg.TraceKEK, cfg.TraceKMSKey, logger)
	if err != nil {
		return nil, err
	}
	return newTraceEncryptor(ctx, cfg, key, logger)
}

// newTraceKey uses the key in AWS KMS if there is an ARN.
func newTraceKey(ctx context.Context, id, kek, arn string, logger *slog.Logger) (envelope.KeyWrapper, error) {
	if arn != "" {
		return awskms.New(ctx, arn, logger)
	}
	key, err := decodeBase64Key(kek)
	if err != nil {
		return nil, fmt.Errorf("decode the audit key %q: %w", id, err)
	}
	wrapper, err := envelope.NewAESGCMKeyWrapper(id, key)
	if err != nil {
		return nil, fmt.Errorf("initialize the audit key %q: %w", id, err)
	}
	return wrapper, nil
}

// newTraceEncryptor encrypts new records with key, and can also read the ones of the
// other keys.
func newTraceEncryptor(ctx context.Context, cfg config.Config, key envelope.KeyWrapper, logger *slog.Logger) (*envelope.Encryptor, error) {
	var others []envelope.KeyWrapper
	for _, other := range cfg.TraceOtherKeys {
		var arn string
		if other.KEK == "" {
			arn = other.ID
		}
		wrapper, err := newTraceKey(ctx, other.ID, other.KEK, arn, logger)
		if err != nil {
			return nil, fmt.Errorf("GATEWAY_TRACE_OTHER_KEYS: %w", err)
		}
		others = append(others, wrapper)
	}
	encryptor, err := envelope.NewEncryptor(key, others...)
	if err != nil {
		return nil, fmt.Errorf("initialize trace encryptor: %w", err)
	}
	return encryptor, nil
}

// maxShownProblems keeps the output readable, for example with the wrong key.
const maxShownProblems = 20

func verifyAudit(ctx context.Context, recorder *audit.Recorder, logged map[string]int64, archive io.Reader, stdout, stderr io.Writer) error {
	problems := 0
	summary, err := recorder.Verify(ctx, logged, archive, func(problem string) {
		if problems++; problems <= maxShownProblems {
			_, _ = fmt.Fprintln(stderr, problem)
		}
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Checked %d records in %d chains.\n", summary.Records, summary.Chains)
	if summary.OlderKey > 0 {
		_, _ = fmt.Fprintf(stdout, "Keep the older keys: %d records need one of GATEWAY_TRACE_OTHER_KEYS.\n", summary.OlderKey)
	}
	if summary.Unprotected > 0 {
		_, _ = fmt.Fprintf(stdout, "Not protected: %d records from before version 0.3.0. If one of them is missing, this check cannot see it.\n", summary.Unprotected)
	}
	if summary.Archived > 0 {
		_, _ = fmt.Fprintf(stdout, "Not checked: %d records that were moved to an archive. Use -archive for them.\n", summary.Archived)
	}
	if logged == nil {
		_, _ = fmt.Fprintln(stdout, "Without -log, this check cannot see if the newest records are missing.")
	}
	if problems > 0 {
		return fmt.Errorf("problems found: %d", problems)
	}
	_, _ = fmt.Fprintln(stdout, "No record is missing or changed.")
	return nil
}

func readAuditLog(path string) (map[string]int64, error) {
	log, err := openInput(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = log.Close() }()
	logged, err := audit.ReadLog(log)
	if err != nil {
		return nil, err
	}
	if len(logged) == 0 {
		return nil, fmt.Errorf("%s has no audit lines of the gateway", path)
	}
	return logged, nil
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
