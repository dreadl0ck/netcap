package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/tcp"
	"github.com/gopacket/gopacket/layers"
)

func isolatedCollector(t *testing.T) *Collector {
	t.Helper()
	c := New(Config{Workers: 1, NoSignalHandling: true, NoPrompt: true,
		BaseLayer: layers.LayerTypeEthernet, DecoderConfig: &config.Config{
			Out: t.TempDir(), Quiet: true, Null: true, IncludeDecoders: "Ethernet,Connection",
		}})
	t.Cleanup(c.Stop)
	return c
}

func TestCaptureOwnership(t *testing.T) {
	input := filepath.Join(t.TempDir(), "capture.pcap")
	workerReplayPCAP(t, input, 1)
	solo := isolatedCollector(t)
	if err := solo.CollectPcap(input); err != nil {
		t.Fatal(err)
	}
	want := solo.GetTotalAuditRecords()
	a, b := isolatedCollector(t), isolatedCollector(t)
	a.config.DecoderConfig.AllowMissingInit = true
	legacy := tcp.StreamFactory
	if err := a.Init(); err != nil {
		t.Fatal(err)
	}
	if err := a.Init(); err != nil || a.tcpFactory == legacy || !a.tcpFactory.FSMOptions.SupportMissingEstablishment {
		t.Fatalf("invalid repeated initialization: %v", err)
	}
	for _, err := range []error{b.Init(), b.PrintConfiguration(), b.CollectPcap(input), b.CollectPcapNG(input), b.CollectBPF(input, "tcp"), b.CollectLive("invalid", "", context.Background())} {
		if !errors.Is(err, ErrCaptureActive) {
			t.Fatalf("overlap: %v", err)
		}
	}
	if _, _, err := b.InitBatching("", "invalid"); !errors.Is(err, ErrCaptureActive) {
		t.Fatalf("batch overlap: %v", err)
	}
	b.Stop()
	b.Stop()
	if entries, err := os.ReadDir(b.outputDir()); err != nil || len(entries) != 0 {
		t.Fatalf("rejected output: %v, %v", entries, err)
	}
	if config.Instance != a.config.DecoderConfig || a.runCtx.Err() != nil || a.goPacketDecoders[layers.LayerTypeEthernet][0] == solo.goPacketDecoders[layers.LayerTypeEthernet][0] || a.packetDecoders[0] == solo.packetDecoders[0] {
		t.Fatal("collector lost its configuration or reused a decoder")
	}
	if err := a.CollectPcap(input); err != nil {
		t.Fatal(err)
	}
	if got := a.GetTotalAuditRecords(); want == 0 || got != want || a.GetNumPackets() != solo.GetNumPackets() || tcp.StreamFactory != legacy {
		t.Fatalf("records after overlap: %d, want %d", got, want)
	}
}

func TestCaptureOwnershipThroughRestore(t *testing.T) {
	a, b := isolatedCollector(t), isolatedCollector(t)
	entered, resume := make(chan struct{}), make(chan struct{})
	if err := a.PrepareCapture(func() (func(), error) {
		return func() { close(entered); <-resume }, nil
	}); err != nil {
		t.Fatal(err)
	}
	_, finish, err := a.beginCapture()
	if err != nil {
		t.Fatal(err)
	}
	err = a.CollectPcap("other")
	finish()
	go a.Stop()
	<-entered
	overlap := b.Init()
	close(resume)
	a.Stop()
	if !errors.Is(err, ErrCaptureActive) || !errors.Is(overlap, ErrCaptureActive) || a.captureSource != "" {
		t.Fatalf("duplicate producer: %v; overlap during restore: %v", err, overlap)
	}
	if err := b.Init(); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureInitRollback(t *testing.T) {
	previous := config.Instance
	for _, late := range []bool{false, true} {
		failed := isolatedCollector(t)
		want := "cannot be negative"
		if late {
			failed.config.FlowExports = true
			failed.config.FlowExportPorts = "invalid"
			want = "invalid flow-export"
		} else {
			failed.config.DecoderConfig.MaxRetainedTCPBytes = -1
		}
		if err := failed.Init(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
		if failed.artifactAnalysisStarted.Load() || failed.netcapLogFile != nil || config.Instance != previous {
			t.Fatal("failed initialization retained resources")
		}
		next := isolatedCollector(t)
		if err := next.Init(); err != nil {
			t.Fatal(err)
		}
		next.Stop()
	}
}
