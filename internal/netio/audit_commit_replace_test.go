
package netio

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func readCommit(t *testing.T, path string) AuditCommit {
	t.Helper()
	data, err := os.ReadFile(path + auditCommitSuffix)
	if err != nil {
		t.Fatal(err)
	}
	var c AuditCommit
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// Regression: Windows NC09 (2026-12-17) failed with
// "finalize Connection: rename .audit-commit-* -> Connection.ncap.gz.commit.json: Access is denied"
// because the marker was replaced while another handle had it open.
func TestAuditCommitReplaceWhileMarkerIsRead(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "Connection.ncap.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c := newAuditCommit()
	f.Write([]byte("0123456789"))
	if err := c.publish(f, 1, false); err != nil {
		t.Fatal(err)
	}
	marker := f.Name() + auditCommitSuffix

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ { // concurrent readers, as live followers or scanners would
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if r, err := os.Open(marker); err == nil {
					buf := make([]byte, 4096)
					r.Read(buf)
					r.Close()
				}
				time.Sleep(3 * time.Millisecond) // transient readers leave gaps, as scanners do
			}
		}()
	}
	for i := int64(2); i < 60; i++ {
		f.Write([]byte("x"))
		if err := c.publish(f, i, false); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	if err := c.publish(f, 60, true); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("final publish: %v", err)
	}
	close(stop)
	wg.Wait()
	if got := readCommit(t, f.Name()); !got.Closed || got.Records != 60 || got.Generation != c.Generation {
		t.Fatalf("unexpected marker %+v", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".audit-commit-*")); len(left) != 0 {
		t.Fatalf("temporary marker files left: %v", left)
	}
}

