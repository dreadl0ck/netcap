//go:build windows

package netio

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestAuditCommitReplaceHeldThenReleased(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "Connection.ncap.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c := newAuditCommit()
	if err := c.publish(f, 1, false); err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(f.Name() + auditCommitSuffix)
	if err != nil {
		t.Fatal(err)
	}
	// plain rename fails while the marker is held open (the original bug)
	tmp := filepath.Join(dir, "probe")
	os.WriteFile(tmp, []byte("{}"), 0o600)
	if err := os.Rename(tmp, f.Name()+auditCommitSuffix); !errors.Is(err, syscall.Errno(5)) {
		held.Close()
		t.Fatalf("expected access denied from plain rename, got %v", err)
	}
	os.Remove(tmp)
	go func() { time.Sleep(300 * time.Millisecond); held.Close() }()
	if err := c.publish(f, 2, true); err != nil {
		t.Fatalf("publish while marker briefly held: %v", err)
	}
	if got := readCommit(t, f.Name()); !got.Closed || got.Records != 2 {
		t.Fatalf("unexpected marker %+v", got)
	}
}
