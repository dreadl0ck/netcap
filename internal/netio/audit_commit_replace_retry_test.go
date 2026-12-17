package netio

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestReplaceFileRetryGivesUpAndKeepsOtherErrors(t *testing.T) {
	calls := 0
	denied := &os.LinkError{Op: "rename", Err: errDeniedForTest}
	start := time.Now()
	if err := replaceFileRetry("a", "b", func(string, string) error { calls++; return denied }); !errors.Is(err, errDeniedForTest) {
		t.Fatalf("got %v", err)
	}
	if calls < 2 || time.Since(start) < replaceRetryBudget {
		t.Fatalf("calls %d after %v", calls, time.Since(start))
	}
	calls = 0
	missing := &os.LinkError{Op: "rename", Err: os.ErrNotExist}
	if err := replaceFileRetry("a", "b", func(string, string) error { calls++; return missing }); !errors.Is(err, os.ErrNotExist) || calls != 1 {
		t.Fatalf("got %v after %d calls", err, calls)
	}
	// a transient denial that clears is retried until it succeeds
	calls = 0
	if err := replaceFileRetry("a", "b", func(string, string) error {
		calls++
		if calls < 3 {
			return denied
		}
		return nil
	}); err != nil || calls != 3 {
		t.Fatalf("got %v after %d calls", err, calls)
	}
}
