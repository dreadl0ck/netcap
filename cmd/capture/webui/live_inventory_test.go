package webui

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

// commitEveryFlush restores the live-capture default, which an offline collector
// started by an earlier test changes for the whole process.
func commitEveryFlush(t *testing.T) {
	t.Helper()
	previous := netio.CommitInterval()
	netio.SetCommitInterval(0)
	t.Cleanup(func() { netio.SetCommitInterval(previous) })
}

func TestLiveConnectionInventoryRefreshesWithoutLosingEvidenceSnapshots(t *testing.T) {
	commitEveryFlush(t)
	out := t.TempDir()
	w := netio.NewAuditRecordWriter(&netio.WriterConfig{Name: "Connection", Type: types.Type_NC_Connection, Out: out, Compress: true, Buffer: true, CompressionBlockSize: 1 << 20})
	if err := w.WriteHeader(types.Type_NC_Connection); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	write := func(sequence uint64) {
		t.Helper()
		if err := w.Write(&types.Connection{ObservationID: id, SnapshotSequence: sequence, SrcIP: "192.0.2.1", DstIP: "198.51.100.1"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	write(1)
	first, err := connectionSnapshotFor(out)
	if err != nil {
		t.Fatal(err)
	}
	write(2)
	second, err := connectionSnapshotFor(out)
	if err != nil || second == first {
		t.Fatal("committed data did not invalidate the inventory", err)
	}
	current := second.selectRows(connectionFilter{})
	if current.TotalCount != 1 || current.Connections[0].SnapshotSequence != 2 || len(second.currentRows()) != 1 {
		t.Fatal(current)
	}
	evidence := second.selectRows(connectionFilter{observationID: id, snapshotSequence: 1})
	if evidence.TotalCount != 1 || evidence.Connections[0].SnapshotSequence != 1 {
		t.Fatal("older evidence snapshot was lost", evidence)
	}
	w.Close(2)
}

func TestLiveHostInventoryKeepsLatestSnapshot(t *testing.T) {
	commitEveryFlush(t)
	out := t.TempDir()
	w := netio.NewAuditRecordWriter(&netio.WriterConfig{Name: "Host", Type: types.Type_NC_Host, Out: out, Compress: true, Buffer: true, CompressionBlockSize: 1 << 20})
	if err := w.WriteHeader(types.Type_NC_Host); err != nil {
		t.Fatal(err)
	}
	for _, count := range []int64{3, 5} {
		if err := w.Write(&types.Host{Addr: "192.0.2.1", NumPackets: count}); err != nil {
			t.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	hosts, err := readHostTraffic(context.Background(), out)
	if err != nil || len(hosts) != 1 || hosts[0].NumPackets != 5 {
		t.Fatal(hosts, err)
	}
	w.Close(2)
}

func TestRunningLiveSourceCanBeSelectedButIncompleteFileCannot(t *testing.T) {
	out := t.TempDir()
	input := filepath.Join(out, "live.pcapng")
	s := NewServer("127.0.0.1:0", out, nil, "", false, false, false, nil, nil, false)
	s.inputFiles = []string{input, "incomplete.pcap"}
	s.fileOutputDirs[input] = out
	s.liveInputs = map[string]*ownedLiveCapture{input: {InputFile: input, Interface: "en0", SessionID: "live-owned"}}
	request := httptest.NewRequest("POST", "/api/set-directory", strings.NewReader(`{"inputFile":"incomplete.pcap"}`))
	rejected := httptest.NewRecorder()
	s.handleSetDirectory(rejected, request)
	if rejected.Code != 400 {
		t.Fatal(rejected.Code, rejected.Body)
	}
	request = httptest.NewRequest("POST", "/api/set-directory", strings.NewReader(`{"inputFile":`+strconv.Quote(input)+`}`))
	accepted := httptest.NewRecorder()
	s.handleSetDirectory(accepted, request)
	if accepted.Code != 200 || s.activeInputFile != input {
		t.Fatal(accepted.Code, accepted.Body)
	}
}
