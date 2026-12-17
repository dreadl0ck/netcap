package collector

import (
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket/layers"
)

// writeSnapshotContractFixture writes the dataset snapshot contract fixture:
// cumulative wire bytes 124, 4512, 12378, 12912 and 13002 by 0, 2, 4, 8 and 11 s
// on one midstream TCP observation, with nothing between 4 and 7.5 s.
// A positive limit keeps only the first limit packets.
func writeSnapshotContractFixture(t *testing.T, limit int) (string, int64) {
	t.Helper()
	wire, input := newBookCapture(t)
	seq := uint32(1000)
	add := func(at time.Duration, size int) {
		if limit > 0 && wire.n >= limit {
			return
		}
		wire.offset = at - time.Duration(wire.n)*100*time.Microsecond
		wire.packet("10.0.0.1", "10.0.0.2", &layers.TCP{SrcPort: 40000, DstPort: 9000, ACK: true, PSH: true, Seq: seq}, strings.Repeat("x", size-54), false)
		seq += uint32(size - 54)
	}
	split := func(at time.Duration, total int) {
		for total > 0 {
			w := min(1514, total)
			if total-w > 0 && total-w < 60 {
				w = total - 60
			}
			add(at, w)
			total -= w
		}
	}
	add(0, 124)
	split(1500*time.Millisecond, 4388)
	split(3500*time.Millisecond, 7866)
	split(7500*time.Millisecond, 534)
	split(10500*time.Millisecond, 90)
	return input, time.Unix(1700000000, 0).UnixNano()
}

func collectConnections(t *testing.T, cfg Config, input string) []*types.Connection {
	t.Helper()
	var rows []*types.Connection
	cfg.DecoderConfig.RecordObserver = func(m proto.Message) {
		if row, ok := m.(*types.Connection); ok {
			rows = append(rows, proto.Clone(row).(*types.Connection))
		}
	}
	if err := New(cfg).CollectPcap(input); err != nil {
		t.Fatal(err)
	}
	return rows
}

// TestOfflineConnectionInitialSnapshot checks NC01: the first packet's
// contribution is its own initial row, so the deltas match the contract.
func TestOfflineConnectionInitialSnapshot(t *testing.T) {
	input, base := writeSnapshotContractFixture(t, 0)
	wantBytes := []int64{124, 4512, 12378, 12912, 13002}
	wantReason := []string{"initial", "interval", "interval", "interval", "eof"}
	wantAt := []time.Duration{0, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10500 * time.Millisecond}
	wantOrdinal := []uint64{1, 4, 10, 11, 12}
	wantAvailable := []uint64{1, 5, 11, 12, 12}
	var reference []string
	for _, workers := range []int{1, 4} {
		for _, budget := range []int64{0, 1} {
			cfg := ultimateCaptureConfig(t.TempDir(), workers, 0)
			cfg.DecoderConfig.IncludeDecoders = "Connection"
			cfg.DecoderConfig.MaxAggregateStateBytes = budget
			cfg.ReassembleConnections = false
			cfg.ConnectionSnapshotInterval = 2 * time.Second
			rows := collectConnections(t, cfg, input)
			if len(rows) != len(wantBytes) {
				t.Fatalf("workers %d budget %d: got %d rows, want %d", workers, budget, len(rows), len(wantBytes))
			}
			var got []string
			for i, row := range rows {
				mark := row.Checkpoint
				if row.TotalSize64 != wantBytes[i] || row.SnapshotSequence != uint64(i+1) || mark == nil || mark.Reason != wantReason[i] ||
					!mark.HasWatermark || time.Duration(mark.SnapshotAtNS-base) != wantAt[i] || mark.InputPacketOrdinal != wantOrdinal[i] || mark.AvailableInputPacketOrdinal != wantAvailable[i] || row.CaptureSequence != uint64(i+1) || row.RunID == "" ||
					mark.Final != (i == len(rows)-1) || row.ObservationID != rows[0].ObservationID {
					t.Fatalf("workers %d budget %d row %d: %v", workers, budget, i, row)
				}
				if row.ObservationQuality != "incomplete" || len(row.ObservationQualityReasons) != 1 || row.ObservationQualityReasons[0] != "midstream" {
					t.Fatalf("row %d quality %q %v", i, row.ObservationQuality, row.ObservationQualityReasons)
				}
				row.RunID = "" // random per run
				got = append(got, row.String())
			}
			if reference == nil {
				reference = got
			} else if strings.Join(got, "\n") != strings.Join(reference, "\n") {
				t.Fatalf("workers %d budget %d differ from the first run", workers, budget)
			}
		}
	}
	// Protocol counts are read at boundaries, so the superseded initial row has
	// none while the interval rows do.
	cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	cfg.DecoderConfig.ProtocolEvidence = true
	cfg.ConnectionSnapshotInterval = 2 * time.Second
	counted := collectConnections(t, cfg, input)
	if len(counted) != 5 || counted[0].ProtocolCounts != nil || counted[1].ProtocolCounts == nil {
		t.Fatalf("protocol counts on initial rows: %v", counted)
	}
	// The final-only run reports the same total and no checkpoint.
	cfg = ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	cfg.ReassembleConnections = false
	final := collectConnections(t, cfg, input)
	if len(final) != 1 || final[0].TotalSize64 != 13002 || final[0].Checkpoint != nil || final[0].ObservationQuality != "incomplete" {
		t.Fatalf("final-only: %v", final)
	}
}

// TestOfflineConnectionPrefixInvariance checks NC02: a replay stopped at
// packet N writes exactly the full run's rows that became available by N,
// apart from its artificial EOF rows, and every row carries capture order.
func TestOfflineConnectionPrefixInvariance(t *testing.T) {
	const n = 10
	full, _ := writeSnapshotContractFixture(t, 0)
	prefix, _ := writeSnapshotContractFixture(t, n)
	run := func(input string, workers int) []*types.Connection {
		cfg := ultimateCaptureConfig(t.TempDir(), workers, 0)
		cfg.DecoderConfig.IncludeDecoders = "Connection"
		cfg.ReassembleConnections = false
		cfg.ConnectionSnapshotInterval = 2 * time.Second
		return collectConnections(t, cfg, input)
	}
	canon := func(rows []*types.Connection, keep func(*types.ConnectionCheckpoint) bool) []string {
		var out []string
		runID := ""
		for i, row := range rows {
			if row.RunID == "" || runID != "" && row.RunID != runID || row.CaptureSequence != uint64(i+1) || row.AvailableAtNS != 0 {
				t.Fatalf("chronology of row %d: %q %d %d", i, row.RunID, row.CaptureSequence, row.AvailableAtNS)
			}
			runID = row.RunID
			if keep(row.Checkpoint) {
				row.RunID = ""
				out = append(out, row.String())
			}
		}
		return out
	}
	for _, workers := range []int{1, 4} {
		fullRows, prefixRows := run(full, workers), run(prefix, workers)
		want := canon(fullRows, func(m *types.ConnectionCheckpoint) bool { return !m.Final && m.AvailableInputPacketOrdinal <= n })
		got := canon(prefixRows, func(m *types.ConnectionCheckpoint) bool { return m.Reason != "eof" && m.Reason != "stopped" })
		if len(want) != 2 || strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("workers %d: prefix rows\n%s\nwant\n%s", workers, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		// The 4 s boundary covers packets up to 10 but only packet 11 reveals it.
		if m := fullRows[2].Checkpoint; m.InputPacketOrdinal != n || m.AvailableInputPacketOrdinal != n+1 {
			t.Fatalf("4 s boundary: %v", m)
		}
	}
}
