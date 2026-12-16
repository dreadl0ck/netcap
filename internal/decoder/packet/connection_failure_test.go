package packet

import (
	"errors"
	"testing"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

type failingSnapshotWriter struct {
	connectionTestWriter
	writeErr, flushErr error
}

func (w *failingSnapshotWriter) Write(m proto.Message) error {
	if w.writeErr != nil {
		return w.writeErr
	}
	return w.connectionTestWriter.Write(m)
}

func (w *failingSnapshotWriter) Flush() error { return w.flushErr }

func TestSnapshotFailureStopsPublication(t *testing.T) {
	for _, backend := range []string{"memory", "spill"} {
		for _, stage := range []string{"write", "flush", "final"} {
			t.Run(backend+"/"+stage, func(t *testing.T) {
				connectionConcurrencySetup(t)
				if backend == "spill" {
					store, err := aggregate.Open(t.TempDir(), 1, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer store.Close()
					defer func() { conf.AggregateStore = nil }()
					conf.AggregateStore = store
				}
				w := &failingSnapshotWriter{}
				d := &Decoder{Writer: w, Type: types.Type_NC_Connection, FlushState: connectionDecoder.FlushState, DeInit: connectionDecoder.DeInit}
				p := connectionBenchmarkPackets(t, 1)[0]
				handlePacket(p)
				if d.FlushCurrentState() != 1 || w.records[0].SnapshotSequence != 1 {
					t.Fatal("first snapshot missing")
				}
				handlePacket(p)
				failure := errors.New("disk full")
				want := int64(1)
				if stage == "flush" {
					w.flushErr = failure
					want++ // accepted by Write, not committed
				} else {
					w.writeErr = failure
				}
				if stage != "final" {
					d.FlushCurrentState()
					w.writeErr, w.flushErr = nil, nil
					if !errors.Is(d.FlushError(), failure) || d.FlushCurrentState() != 0 {
						t.Fatal("flush error was lost")
					}
				}
				if err := d.DeInitFunc(); !errors.Is(err, failure) {
					t.Fatalf("finalization: %v", err)
				}
				if d.NumRecords() != want || int64(len(w.records)) != want {
					t.Fatalf("accepted=%d records=%d want=%d", d.NumRecords(), len(w.records), want)
				}
			})
		}
	}
}
