package mlfeatures

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

func TestMakeRowNaNAndNamed(t *testing.T) {
	rec := &types.Connection{ObservationID: "obs-1", SnapshotSequence: 7}
	row := MakeRow(rec, SchemaV09, true)
	if row.Schema != SchemaV09 || row.ID != "obs-1" || row.Seq != 7 {
		t.Fatalf("row identity: %+v", row)
	}
	if len(row.Vals) != len(Names(SchemaV09)) || len(row.Names) != len(row.Vals) {
		t.Fatalf("named width names=%d vals=%d", len(row.Names), len(row.Vals))
	}
	encoded, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"peer_beacon_iat_cv":null`)) {
		t.Fatalf("NaN was not encoded as null: %s", encoded)
	}
	plain := MakeRow(rec, SchemaV08, false)
	if len(plain.Vals) != len(V08Names) || plain.Names != nil || plain.Feat != nil {
		t.Fatalf("unnamed v0.8 row: %+v", plain)
	}
}

func TestExporterMatchesVector(t *testing.T) {
	rec := &types.Connection{
		ObservationID: "obs-2", SnapshotSequence: 3,
		DNSContext:  &types.ConnectionDNSContext{HasPriorDNS: true, DNSQNameEntropy: 2.5},
		L2Context:   &types.ConnectionL2Context{SrcARP300S: 3},
		DNSQuery:    &types.ConnectionDNSQuery{Present: true, QNameEntropy: 4.1, TXT: true},
		PeerHistory: &types.ConnectionPeerHistory{BeaconCount: 2, BeaconIATCV: math.NaN()},
	}
	var buf bytes.Buffer
	exp, err := NewExporter(&buf, SchemaV09, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Write(rec); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`"peer_beacon_iat_cv":null`)) && !bytes.Contains(buf.Bytes(), []byte("null")) {
		t.Fatalf("expected NaN encoded as null: %s", buf.Bytes())
	}
	var got Row
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := Vector(rec, SchemaV09)
	if len(got.Vals) != len(want) {
		t.Fatalf("width %d want %d", len(got.Vals), len(want))
	}
	for i := range want {
		if math.IsNaN(want[i]) {
			continue
		}
		if float64(got.Vals[i]) != want[i] {
			t.Fatalf("vals[%d]=%v want %v", i, got.Vals[i], want[i])
		}
	}
	if got.Feat["l2_src_arp_300s"] != 3 || got.Feat["dnsq_txt"] != 1 {
		t.Fatalf("named features: %+v", got.Feat)
	}
}

func TestExportAuditRoundTrip(t *testing.T) {
	dir := t.TempDir()
	w := netio.NewAuditRecordWriter(&netio.WriterConfig{
		Out: dir, Name: "Connection", Type: types.Type_NC_Connection, Proto: true, Compress: true, Buffer: true,
		MemBufferSize: 1024, CompressionBlockSize: 1 << 20,
	})
	if err := w.WriteHeader(types.Type_NC_Connection); err != nil {
		t.Fatal(err)
	}
	rec := &types.Connection{
		ObservationID: "obs-1", SnapshotSequence: 1, SrcIP: "192.0.2.10", DstIP: "198.51.100.20",
		DNSContext:  &types.ConnectionDNSContext{HasPriorDNS: true, DNSQNameEntropy: 2.5},
		L2Context:   &types.ConnectionL2Context{SrcARP300S: 3},
		DNSQuery:    &types.ConnectionDNSQuery{Present: true, QNameEntropy: 4.1, TXT: true},
		PeerHistory: &types.ConnectionPeerHistory{BeaconCount: 2, ServiceUnseen: false},
	}
	if err := w.Write(rec); err != nil {
		t.Fatal(err)
	}
	w.Close(1)

	var buf bytes.Buffer
	if err := ExportAudit(dir, SchemaV09, true, &buf); err != nil {
		t.Fatal(err)
	}
	var got Row
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json: %v\n%s", err, buf.Bytes())
	}
	if got.Schema != SchemaV09 || len(got.Vals) != len(Names(SchemaV09)) {
		t.Fatalf("export row: %+v", got)
	}
	if got.Feat["l2_src_arp_300s"] != 3 || got.Feat["dnsq_txt"] != 1 {
		t.Fatalf("v0.9 named features: %+v", got.Feat)
	}

	out := filepath.Join(dir, "features.jsonl.gz")
	if err := Export(dir, SchemaV08, false, out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeSchema(t *testing.T) {
	got, err := NormalizeSchema("")
	if err != nil || got != SchemaV08 {
		t.Fatalf("default schema %q %v", got, err)
	}
	if _, err := NormalizeSchema("v1"); err == nil {
		t.Fatal("expected unknown schema error")
	}
}
