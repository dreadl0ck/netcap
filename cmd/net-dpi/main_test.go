package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/mlfeatures"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

func TestNetDPISchemasAndBackwardCompatibleV08(t *testing.T) {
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

	bin := filepath.Join(t.TempDir(), "net-dpi")
	build := exec.Command("go", "build", "-tags", "nodpi,noyara", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=go1.27.5", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build net-dpi: %v\n%s", err, out)
	}

	run := func(schema string) row {
		t.Helper()
		cmd := exec.Command(bin, "-dir", dir, "-schema", schema, "-named")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("run %s: %v\n%s", schema, err, out)
		}
		var got row
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("json %s: %v\n%s", schema, err, out)
		}
		return got
	}

	v08 := run(mlfeatures.SchemaV08)
	if v08.Schema != mlfeatures.SchemaV08 || len(v08.Vals) != len(mlfeatures.V08Names) {
		t.Fatalf("v0.8 output: %+v", v08)
	}
	if _, ok := v08.Feat["l2_src_arp_300s"]; ok {
		t.Fatal("v0.8 output included v0.9 columns")
	}
	v09 := run(mlfeatures.SchemaV09)
	if len(v09.Vals) != len(mlfeatures.V08Names)+len(mlfeatures.V09ExtraNames) {
		t.Fatalf("v0.9 width %d", len(v09.Vals))
	}
	for i := range v08.Vals {
		if v08.Vals[i] != v09.Vals[i] {
			t.Fatalf("v0.8 prefix changed at %d", i)
		}
	}
	if v09.Feat["l2_src_arp_300s"] != 3 || v09.Feat["dnsq_txt"] != 1 {
		t.Fatalf("v0.9 named features: %+v", v09.Feat)
	}
}
