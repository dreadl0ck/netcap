package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/dreadl0ck/netcap/internal/mlfeatures"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

func TestMLFeaturesCaptureAndExportMatch(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "dns.pcap")
	writeDNSFixture(t, input)

	bin := filepath.Join(root, "net")
	build := exec.Command("go", "build", "-tags", "nodpi,noyara", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=go1.27.5", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build net: %v\n%s", err, out)
	}

	plainOut := filepath.Join(root, "plain")
	runNet(t, bin, "capture", "-read", input, "-out", plainOut, "-quiet", "-y", "-include", "Connection,DNS")
	if _, err := os.Stat(filepath.Join(plainOut, "ml-features.jsonl")); err == nil {
		t.Fatal("default capture wrote ML features")
	}

	for _, tc := range []struct {
		name   string
		schema string
		named  bool
		v09    bool
	}{
		{name: "v08", schema: mlfeatures.SchemaV08},
		{name: "v08-named", schema: mlfeatures.SchemaV08, named: true},
		{name: "v09", schema: mlfeatures.SchemaV09, v09: true},
		{name: "v09-named", schema: mlfeatures.SchemaV09, named: true, v09: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(root, tc.name)
			args := []string{"capture", "-read", input, "-out", out, "-quiet", "-y", "-include", "Connection,DNS", "-ml-features", "-ml-schema", tc.schema}
			if tc.named {
				args = append(args, "-ml-features-named")
			}
			if tc.v09 {
				args = append(args, "-connection-v09-context")
			}
			runNet(t, bin, args...)

			capturePath := filepath.Join(out, "ml-features.jsonl")
			captureRows := readJSONL(t, capturePath)
			if len(captureRows) == 0 {
				t.Fatal("capture wrote no ML feature rows")
			}

			exportArgs := []string{"export", "-ml-features", "-dir", out, "-ml-schema", tc.schema}
			if tc.named {
				exportArgs = append(exportArgs, "-ml-features-named")
			}
			exported := runNet(t, bin, exportArgs...)
			exportRows := parseJSONL(t, exported)
			if len(exportRows) != len(captureRows) {
				t.Fatalf("row count capture=%d export=%d", len(captureRows), len(exportRows))
			}

			fileExport := filepath.Join(root, tc.name+".jsonl")
			fileArgs := []string{"export", "-ml-features", "-read", filepath.Join(out, "Connection.ncap.gz"), "-ml-schema", tc.schema, "-ml-features-out", fileExport}
			if tc.named {
				fileArgs = append(fileArgs, "-ml-features-named")
			}
			runNet(t, bin, fileArgs...)
			fileRows := readJSONL(t, fileExport)

			wantWidth := len(mlfeatures.Names(tc.schema))
			records := readConnections(t, out)
			if len(records) != len(captureRows) {
				t.Fatalf("connection records=%d feature rows=%d", len(records), len(captureRows))
			}
			for i, rec := range records {
				assertFeatureRow(t, captureRows[i], rec, tc.schema, tc.named, wantWidth)
				assertFeatureRow(t, exportRows[i], rec, tc.schema, tc.named, wantWidth)
				assertFeatureRow(t, fileRows[i], rec, tc.schema, tc.named, wantWidth)
				if string(captureRows[i]) != string(exportRows[i]) || string(captureRows[i]) != string(fileRows[i]) {
					t.Fatalf("JSONL mismatch at row %d\ncapture=%s\nexport=%s\nfile=%s", i, captureRows[i], exportRows[i], fileRows[i])
				}
			}
			if tc.schema == mlfeatures.SchemaV08 {
				var row mlfeatures.Row
				if err := json.Unmarshal(captureRows[0], &row); err != nil {
					t.Fatal(err)
				}
				if _, ok := row.Feat["l2_src_arp_300s"]; ok {
					t.Fatal("v0.8 output included v0.9 columns")
				}
			}
		})
	}

	gzOut := filepath.Join(root, "gzip")
	gzPath := filepath.Join(gzOut, "features.jsonl.gz")
	runNet(t, bin, "capture", "-read", input, "-out", gzOut, "-quiet", "-y", "-include", "Connection,DNS", "-ml-features", "-ml-features-out", gzPath)
	if _, err := os.Stat(gzPath); err != nil {
		t.Fatal(err)
	}
	if got := readGzipJSONL(t, gzPath); len(got) == 0 {
		t.Fatal("gzip ML feature output was empty")
	}
}

func writeDNSFixture(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.53"), Protocol: layers.IPProtocolUDP}
		udp := &layers.UDP{SrcPort: 40000, DstPort: 53}
		if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		dns := &layers.DNS{ID: uint16(i + 1), RD: true, Questions: []layers.DNSQuestion{{Name: []byte("api.example.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, dns); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(int64(i+1), 0), CaptureLength: len(data), Length: len(data)}, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func runNet(t *testing.T, bin string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("net %v: %v\n%s", args, err, out)
	}
	return out
}

func readJSONL(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return parseJSONL(t, data)
}

func parseJSONL(t *testing.T, data []byte) [][]byte {
	t.Helper()
	var rows [][]byte
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		rows = append(rows, append([]byte(nil), line...))
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return rows
}

func readGzipJSONL(t *testing.T, path string) [][]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	data, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	return parseJSONL(t, data)
}

func readConnections(t *testing.T, dir string) []*types.Connection {
	t.Helper()
	path := filepath.Join(dir, "Connection.ncap.gz")
	r, err := netio.Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.ReadHeader(); err != nil {
		t.Fatal(err)
	}
	var out []*types.Connection
	for {
		rec := new(types.Connection)
		if err := r.Next(rec); err != nil {
			if err == io.EOF {
				return out
			}
			t.Fatal(err)
		}
		out = append(out, rec)
	}
}

func assertFeatureRow(t *testing.T, raw []byte, rec *types.Connection, schema string, named bool, width int) {
	t.Helper()
	var row mlfeatures.Row
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatalf("json: %v\n%s", err, raw)
	}
	if row.Schema != schema || row.ID != rec.ObservationID || row.Seq != rec.SnapshotSequence {
		t.Fatalf("row identity %+v vs %s/%d", row, rec.ObservationID, rec.SnapshotSequence)
	}
	if len(row.Vals) != width {
		t.Fatalf("width %d want %d", len(row.Vals), width)
	}
	want := mlfeatures.Vector(rec, schema)
	for i := range want {
		if math.IsNaN(want[i]) {
			continue
		}
		if float64(row.Vals[i]) != want[i] {
			t.Fatalf("vals[%d]=%v want %v", i, row.Vals[i], want[i])
		}
	}
	if named {
		if len(row.Names) != width || len(row.Feat) != width {
			t.Fatalf("named width names=%d features=%d", len(row.Names), len(row.Feat))
		}
	} else if row.Names != nil || row.Feat != nil {
		t.Fatal("unnamed row included names or features")
	}
}
