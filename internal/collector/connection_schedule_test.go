package collector

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket/layers"
)

func TestOfflineConnectionSchedule(t *testing.T) {
	wire, input := newBookCapture(t)
	for i, seconds := range []int{0, 1, 2, 1, 8, 9} {
		wire.offset = time.Duration(seconds)*time.Second - time.Duration(i)*100*time.Microsecond
		wire.packet("192.0.2.1", "192.0.2.2", &layers.TCP{SrcPort: 10000, DstPort: 80, ACK: true, Seq: uint32(i)}, "x", false)
	}
	for _, mode := range []string{"interval", "packets", "default"} {
		var reference []string
		for _, workers := range []int{1, 4, 16} {
			for _, budget := range []int64{0, 1} {
				t.Run(fmt.Sprintf("%s/%d/%d", mode, workers, budget), func(t *testing.T) {
					cfg := ultimateCaptureConfig(t.TempDir(), workers, 0)
					cfg.DecoderConfig.IncludeDecoders = "Connection"
					cfg.DecoderConfig.MaxAggregateStateBytes = budget
					cfg.ReassembleConnections = false
					var want []int64
					switch mode {
					case "interval":
						cfg.ConnectionSnapshotInterval = 2 * time.Second
						want = []int64{1, 2, 4, 6}
					case "packets":
						cfg.ConnectionSnapshotPackets = 2
						want = []int64{1, 2, 4, 6, 6}
					default:
						want = []int64{6}
					}
					var rows []*types.Connection
					cfg.DecoderConfig.RecordObserver = func(m proto.Message) {
						if row, ok := m.(*types.Connection); ok {
							rows = append(rows, proto.Clone(row).(*types.Connection))
						}
					}
					if err := New(cfg).CollectPcap(input); err != nil {
						t.Fatal(err)
					}
					if len(rows) != len(want) {
						t.Fatalf("got %d snapshots, want %d", len(rows), len(want))
					}
					var got []string
					for i, row := range rows {
						if row.SnapshotSequence != uint64(i+1) || row.NumPackets64 != want[i] || row.ObservationID != rows[0].ObservationID {
							t.Fatal(row)
						}
						mark := row.Checkpoint
						if mode == "default" {
							if mark != nil {
								t.Fatal(mark)
							}
						} else if mark == nil || !mark.HasWatermark || mark.InputPacketOrdinal != uint64(want[i]) || mark.Final != (i == len(rows)-1) || (mark.Reason == "initial") != (i == 0) {
							t.Fatal(mark)
						}
						// Schedules number their rows; the final-only default stays unchanged.
						if (mark != nil) != (row.RunID != "") || mark != nil && row.CaptureSequence != uint64(i+1) {
							t.Fatal("chronology", row.RunID, row.CaptureSequence)
						}
						row.RunID = "" // random per run
						got = append(got, row.String())
					}
					if reference == nil {
						reference = got
					} else if !reflect.DeepEqual(got, reference) {
						t.Fatalf("worker or storage mismatch: %v vs %v", got, reference)
					}
				})
			}
		}
	}
}

func TestMultiConnectionSnapshotOrderMatchesMemoryAndSpill(t *testing.T) {
	wire, input := newBookCapture(t)
	for i, seconds := range []int{0, 1, 2, 3, 4, 5} {
		wire.offset = time.Duration(seconds)*time.Second - time.Duration(i)*100*time.Microsecond
		wire.packet("192.0.2.1", "192.0.2.2", &layers.TCP{SrcPort: 10000, DstPort: 80, ACK: true, Seq: uint32(i + 1)}, "a", false)
		wire.packet("192.0.2.3", "192.0.2.4", &layers.TCP{SrcPort: 10001, DstPort: 80, ACK: true, Seq: uint32(i + 1)}, "b", false)
		wire.packet("198.51.100.1", "198.51.100.2", &layers.TCP{SrcPort: 10002, DstPort: 443, ACK: true, Seq: uint32(i + 1)}, "c", false)
	}
	var reference []string
	for _, workers := range []int{1, 4} {
		for _, budget := range []int64{0, 1, 2048} {
			cfg := ultimateCaptureConfig(t.TempDir(), workers, 0)
			cfg.DecoderConfig.IncludeDecoders = "Connection"
			cfg.DecoderConfig.MaxAggregateStateBytes = budget
			cfg.ReassembleConnections = false
			cfg.ConnectionSnapshotInterval = 2 * time.Second
			var rows []*types.Connection
			cfg.DecoderConfig.RecordObserver = func(m proto.Message) {
				if row, ok := m.(*types.Connection); ok {
					clone := proto.Clone(row).(*types.Connection)
					clone.RunID = ""
					rows = append(rows, clone)
				}
			}
			if err := New(cfg).CollectPcap(input); err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				t.Fatal("no snapshots")
			}
			got := make([]string, len(rows))
			for i, row := range rows {
				if row.Checkpoint == nil {
					t.Fatal(row)
				}
				got[i] = row.String()
			}
			if reference == nil {
				reference = got
				continue
			}
			if !reflect.DeepEqual(got, reference) {
				t.Fatalf("workers %d budget %d snapshot order or content diverged", workers, budget)
			}
		}
	}
}

func TestConnectionPrefixRange(t *testing.T) {
	for n, ok := range map[int]bool{-1: false, 0: true, 30: true, 64: true, 65: false} {
		c := &Collector{config: &Config{DecoderConfig: &config.Config{ConnectionPrefixPackets: n}}}
		if err := c.validateConnectionSchedule(); (err == nil) != ok {
			t.Fatalf("%d: %v", n, err)
		}
	}
}
