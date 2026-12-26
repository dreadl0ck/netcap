package collector

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/gopacket/gopacket/layers"
)

func TestCaptureStreamUsesLargeBufferAndCountsFileBytes(t *testing.T) {
	frame := rawPacketFixture(t, false, 64)
	pcap := inputPCAPHeader(binary.LittleEndian, false, 64, layers.LinkTypeEthernet)
	pcap = append(pcap, inputPCAPRecord(binary.LittleEndian, 1, 0, 64, 64, frame)...)
	path := filepath.Join(t.TempDir(), "one.pcap")
	if err := os.WriteFile(path, pcap, 0600); err != nil {
		t.Fatal(err)
	}
	r, f, err := openCaptureInput(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err = r.ReadPacketData(); err != nil {
		t.Fatal(err)
	}
	got := captureFileBytes(r)
	if got == nil || got.Load() <= 0 {
		t.Fatalf("file bytes not counted: %v", got)
	}
	if captureInputBufferSize < 1<<20 {
		t.Fatalf("capture buffer %d is smaller than 1 MiB", captureInputBufferSize)
	}
}

func TestCaptureStreamReadsGzipPCAPNG(t *testing.T) {
	frame := rawPacketFixture(t, false, 64)
	ng := append(inputNGSection(binary.LittleEndian), inputNGInterface(binary.LittleEndian, 1, 1)...)
	ng = append(ng, inputNGPacket(binary.LittleEndian, 0, 64, 64, frame)...)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(ng); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "one.pcapng.gz")
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	r, f, err := openCaptureInput(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, _, err := r.ReadPacketData()
	if err != nil || !bytes.Equal(data, frame) {
		t.Fatalf("gzip pcapng read: %v %d", err, len(data))
	}
}

func TestCollectCaptureInputSinglePassSetsCountedPackets(t *testing.T) {
	frame := rawPacketFixture(t, false, 64)
	pcap := inputPCAPHeader(binary.LittleEndian, false, 64, layers.LinkTypeEthernet)
	for i := 0; i < 3; i++ {
		pcap = append(pcap, inputPCAPRecord(binary.LittleEndian, uint32(i+1), 0, 64, 64, frame)...)
	}
	in := filepath.Join(t.TempDir(), "three.pcap")
	if err := os.WriteFile(in, pcap, 0600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	cfg := ultimateCaptureConfig(out, 1, 0)
	if err := New(cfg).CollectPcap(in); err != nil {
		t.Fatal(err)
	}
	var report CaptureInputReport
	readInputJSON(t, filepath.Join(out, "capture-input.json"), &report)
	if report.CountedPackets != 3 || report.ProcessedPackets != 3 || report.Status != "complete" {
		t.Fatalf("single-pass report: %+v", report)
	}
}

func TestStageCaptureInputCopiesAndCleansUp(t *testing.T) {
	srcDir := t.TempDir()
	scratch := t.TempDir()
	src := filepath.Join(srcDir, "sample.pcap")
	payload := []byte("pcap-bytes")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	staged, cleanup, err := stageCaptureInput(src, scratch)
	if err != nil {
		t.Fatal(err)
	}
	if staged == src {
		t.Fatal("expected a distinct staged copy")
	}
	got, err := os.ReadFile(staged)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("staged copy mismatch: %v %q", err, got)
	}
	cleanup()
	if _, err = os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("staged copy remained: %v", err)
	}
}

func TestStageCaptureInputSkipsCopyWhenAlreadyLocal(t *testing.T) {
	scratch := t.TempDir()
	src := filepath.Join(scratch, "already.pcap")
	if err := os.WriteFile(src, []byte("local"), 0600); err != nil {
		t.Fatal(err)
	}
	staged, cleanup, err := stageCaptureInput(src, scratch)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if staged != src {
		t.Fatalf("local input was copied to %s", staged)
	}
}

func TestCollectCaptureInputStagesThenExtracts(t *testing.T) {
	frame := rawPacketFixture(t, false, 64)
	pcap := inputPCAPHeader(binary.LittleEndian, false, 64, layers.LinkTypeEthernet)
	pcap = append(pcap, inputPCAPRecord(binary.LittleEndian, 1, 0, 64, 64, frame)...)
	src := filepath.Join(t.TempDir(), "stage.pcap")
	if err := os.WriteFile(src, pcap, 0600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	scratch := t.TempDir()
	cfg := ultimateCaptureConfig(out, 1, 0)
	cfg.StageInput = true
	cfg.InputScratchDir = scratch
	if err := New(cfg).CollectPcap(src); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(scratch)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("staged files remained: %v", entries)
	}
}

func TestReassemblyLogDefaultsToWarn(t *testing.T) {
	out := t.TempDir()
	c := New(Config{
		Workers: 1, PacketBufferSize: 10, NoPrompt: true, NoSignalHandling: true,
		DecoderConfig: &config.Config{Out: out, Quiet: true},
	})
	if err := c.initLogging(); err != nil {
		t.Fatal(err)
	}
	if len(c.atomicLogLevels) < 5 {
		t.Fatalf("missing reassembly log level: %d", len(c.atomicLogLevels))
	}
	level := c.atomicLogLevels[4].Level().String()
	if level != "warn" {
		t.Fatalf("reassembly log level %s, want warn", level)
	}
}

func TestDefaultAggregateBudgetIsOneGiB(t *testing.T) {
	if got := DefaultConfig.DecoderConfig.MaxAggregateStateBytes; got != 1<<30 {
		t.Fatalf("default aggregate budget %d", got)
	}
}
