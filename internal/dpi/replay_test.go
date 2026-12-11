//go:build !nodpi

package dpi

import (
	dpitypes "github.com/dreadl0ck/go-dpi/types"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestReplayCopiesNeverAdvanceLiveFlow(t *testing.T) {
	InitWithConfig("ndpi", RuntimeConfig{Workers: 1, MaxFlows: 8})
	defer Destroy()
	packet := performancePacket(t, 1, false, false)
	GetProtocols(packet)
	s := dpiPool.shards[0]
	before := s.processed
	key, _, _ := packetKey(packet)
	for range 4 {
		var replay Replay
		copy := gopacket.NewPacket(packet.Data(), layers.LayerTypeEthernet, gopacket.Default)
		copy.Metadata().CaptureInfo = packet.Metadata().CaptureInfo
		replay.Protocols(copy)
		replay.Close()
	}
	if s.processed != before || s.flows[key].packets != 1 {
		t.Fatal("buffered copies consumed live inspection budget")
	}
}

func TestReplayKeepsNativeContextAliveUntilClose(t *testing.T) {
	InitWithConfig("ndpi", RuntimeConfig{Workers: 1, MaxFlows: 8})
	var replay Replay
	replay.Protocols(performancePacket(t, 1, false, false))
	defer replay.Close()
	started, done := make(chan struct{}), make(chan struct{})
	go func() { close(started); Destroy(); close(done) }()
	<-started
	select {
	case <-done:
		t.Fatal("native pool destroyed with outstanding replay state")
	case <-time.After(20 * time.Millisecond):
	}
	replay.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not release DPI lifecycle lock")
	}
}

func TestReplayReadsAccumulatedLiveLabelsWithoutChangingCurrentResults(t *testing.T) {
	InitWithConfig("ndpi", RuntimeConfig{Workers: 1, MaxFlows: 8})
	defer Destroy()
	GetProtocols(performancePacket(t, 1, false, false))
	s := dpiPool.shards[0]
	key, _, _ := packetKey(performancePacket(t, 1, false, false))
	f := s.flows[key]
	f.packets = dpitypes.MaxPacketsPerFlow
	f.native.Count = 1
	f.native.Results[0].Protocol = "FIRST"
	GetProtocols(performancePacket(t, 1, false, false))
	f.native.Results[0].Protocol = "SECOND"
	current := GetProtocols(performancePacket(t, 1, false, false))
	if _, ok := current["FIRST"]; ok {
		t.Fatal("live API changed from current results to accumulated labels")
	}
	var replay Replay
	defer replay.Close()
	got := replay.Protocols(performancePacket(t, 1, false, false))
	if len(got) != 2 {
		t.Fatal("enrichment lost an earlier connection label", got)
	}
	delete(got, "FIRST")
	if len(f.seen) != 2 {
		t.Fatal("snapshot exposed mutable flow state")
	}
}
