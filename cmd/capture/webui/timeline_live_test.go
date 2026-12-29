package webui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

// A growing live directory indexes its committed prefix; a newer commit is a
// new generation on the next request, never an indexing error.
func TestTimelineIndexesGrowingLiveOutput(t *testing.T) {
	commitEveryFlush(t)
	out := t.TempDir()
	w := netio.NewAuditRecordWriter(&netio.WriterConfig{Name: "DNS", Type: types.Type_NC_DNS, Out: out, Compress: true, Buffer: true, CompressionBlockSize: 1 << 20})
	if err := w.WriteHeader(types.Type_NC_DNS); err != nil {
		t.Fatal(err)
	}
	defer w.Close(0)
	write := func(ts int64) {
		t.Helper()
		if err := w.Write(&types.DNS{Timestamp: ts, SrcIP: "192.0.2.1", DstIP: "192.0.2.53"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	write(100)
	generation, files, err := timelineFingerprint(out)
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if _, live := files[0].info.(committedAuditInfo); !live {
		t.Fatal("live audit file was not bounded to its commit")
	}
	write(200)
	// Bytes of an in-progress member beyond the commit must be ignored.
	f, err := os.OpenFile(filepath.Join(out, "DNS.ncap.gz"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{0x1f, 0x8b, 0x08, 0, 0}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	entry := &timelineIndexEntry{finished: make(chan struct{}), state: timelineStateIndexing}
	buildTimelineIndex(entry, out, generation, files)
	if entry.state != timelineStateReady || entry.index == nil || entry.index.TotalEvents != 1 {
		t.Fatalf("committed prefix not indexed: %s %s %+v", entry.state, entry.errMsg, entry.index)
	}
	next, _, err := timelineFingerprint(out)
	if err != nil || next == generation {
		t.Fatal("a newer commit kept the old generation", err)
	}
	if index := waitForTimelineIndex(t, out); index.TotalEvents != 2 {
		t.Fatalf("next request indexed %d events, want 2", index.TotalEvents)
	}
}
