package vulnfeed

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	ctx, cancel := context.WithCancel(context.Background())
	calls := map[string]int{}
	ok := Importer{Name: "good", Fn: func(context.Context, *sql.DB, Opener) (string, int, error) {
		calls["good"]++
		return "r1", 7, nil
	}}
	failing := Importer{Name: "bad", Fn: func(context.Context, *sql.DB, Opener) (string, int, error) {
		calls["bad"]++
		cancel() // end Run after this first pass
		return "", 0, errors.New("boom")
	}}

	done := make(chan struct{})
	go func() { Run(ctx, nil, nil, time.Hour, failing, ok); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after ctx was canceled")
	}

	if calls["good"] != 1 || calls["bad"] != 1 {
		t.Fatalf("calls %v, want each importer once", calls)
	}
	out := buf.String()
	if !strings.Contains(out, "vulnfeed: good revision r1, 7 rows") {
		t.Fatalf("missing success line in %q", out)
	}
	// The failing importer canceled ctx itself, so its error is not logged;
	// check a failure is logged while ctx is live.
	buf.Reset()
	Run(cancelAfter(t), nil, nil, time.Hour, Importer{Name: "bad", Fn: func(context.Context, *sql.DB, Opener) (string, int, error) {
		return "", 0, errors.New("boom")
	}})
	if !strings.Contains(buf.String(), "vulnfeed: bad import failed: boom") {
		t.Fatalf("missing failure line in %q", buf.String())
	}
}

// cancelAfter returns a context canceled shortly after the first pass.
func cancelAfter(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}
