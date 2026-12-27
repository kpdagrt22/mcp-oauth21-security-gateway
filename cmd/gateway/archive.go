package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const archiveUsage = `Usage: mcp-gateway archive -before <time> > <file>
       mcp-gateway archive -remove <file>

Moves old audit records out of the database. The first command writes them to
standard output, still encrypted, and changes nothing. Store the file in a safe
place. The second command then deletes the records in the file from the database.
"mcp-gateway audit -archive <file>" reads and checks them. It needs
GATEWAY_DATABASE_URL and GATEWAY_TRACE_KEK, and GATEWAY_TRACE_KEY_ID if the
gateway uses it.

Options:
`

// archiveCommand moves old audit records into a file.
func archiveCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("archive", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprint(stderr, archiveUsage)
		flags.PrintDefaults()
	}
	var before time.Time
	flags.Func("before", "write the records from before this `time`: a duration such as 2160h (90 days), or 2026-12-01T00:00:00Z", timeFlag(&before, time.Now()))
	remove := flags.String("remove", "", "delete the records in this `file` from the database, - for standard input")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if before.IsZero() == (*remove == "") {
		return errors.New("use either -before or -remove")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	persistence, recorder, err := openAuditTrail(ctx, slog.New(slog.NewJSONHandler(stderr, nil)))
	if err != nil {
		return err
	}
	defer persistence.Close()

	if *remove == "" {
		out := bufio.NewWriter(stdout)
		records, err := recorder.WriteArchive(ctx, out, before)
		if err := errors.Join(err, out.Flush()); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stderr, "Wrote %d records from before %s. They are still in the database.\n", records, before.UTC().Format(time.RFC3339))
		return nil
	}

	file, err := openInput(*remove)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	problems := 0
	result, err := recorder.RemoveArchived(ctx, file, func(eventID string, err error) {
		if problems++; problems <= maxShownProblems {
			_, _ = fmt.Fprintf(stderr, "record %s: %v\n", eventID, err)
		}
	})
	if err != nil {
		return fmt.Errorf("%w (removed %d records; it is safe to run this again)", err, result.Removed)
	}
	_, _ = fmt.Fprintf(stdout, "Removed %d of %d records from the database.\n", result.Removed, result.Records)
	if problems > 0 {
		return fmt.Errorf("%d records could not be read and stay in the database; is it the right key?", problems)
	}
	return nil
}

// openInput opens a file, or standard input for "-".
func openInput(path string) (io.ReadCloser, error) {
	if path == "-" {
		return io.NopCloser(os.Stdin), nil
	}
	return os.Open(path) //nolint:gosec // The operator chooses the path.
}
