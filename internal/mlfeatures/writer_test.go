package mlfeatures

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/gogo/protobuf/proto"

	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

type memConnWriter struct {
	records []*types.Connection
}

func (w *memConnWriter) Write(msg proto.Message) error {
	w.records = append(w.records, proto.Clone(msg).(*types.Connection))
	return nil
}
func (w *memConnWriter) WriteHeader(types.Type) error { return nil }
func (w *memConnWriter) Close(int64) (string, int64)  { return "", 0 }
func (w *memConnWriter) Flush() error                 { return nil }

func TestWrapConnectionWriterStreamsJSONL(t *testing.T) {
	var buf bytes.Buffer
	exp, err := NewExporter(&buf, SchemaV08, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	inner := &memConnWriter{}
	w := WrapConnectionWriter(inner, exp)
	rec := &types.Connection{ObservationID: "obs-wrap", SnapshotSequence: 4, DNSContext: &types.ConnectionDNSContext{HasPriorDNS: true}}
	if err := w.Write(rec); err != nil {
		t.Fatal(err)
	}
	if len(inner.records) != 1 {
		t.Fatalf("inner writes %d", len(inner.records))
	}
	var got Row
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "obs-wrap" || got.Seq != 4 || len(got.Vals) != len(V08Names) || got.Vals[0] != 1 {
		t.Fatalf("wrapped row: %+v", got)
	}
	if WrapConnectionWriter(inner, nil) != inner {
		t.Fatal("nil exporter should leave the writer unchanged")
	}
	_ = netio.WriterError(w)
}
