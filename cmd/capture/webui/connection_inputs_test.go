package webui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/dreadl0ck/netcap/types"
)

var modelInputs = RuntimeConfig{ConnectionSnapshotInterval: 2 * time.Second, ConnectionV09Context: true}

func TestConnectionInputsNeedTheConnectionDecoder(t *testing.T) {
	for _, v := range []struct {
		rc               RuntimeConfig
		include, exclude string
		want             []string
	}{
		{RuntimeConfig{}, "", "", []string{"-connection-snapshot-interval=0s", "-connection-v09-context=false"}},
		{modelInputs, "", "", []string{"-connection-snapshot-interval=2s", "-connection-v09-context=true"}},
		{modelInputs, "DNS, Connection", "HTTP", []string{"-connection-snapshot-interval=2s", "-connection-v09-context=true"}},
		{modelInputs, "DNS,HTTP", "", []string{"-connection-snapshot-interval=0s", "-connection-v09-context=false"}},
		{modelInputs, "", "HTTP,Connection", []string{"-connection-snapshot-interval=0s", "-connection-v09-context=false"}},
	} {
		args := (&jobSettings{Runtime: v.rc, IncludeDecoders: v.include, ExcludeDecoders: v.exclude}).helperArgs()
		for _, want := range v.want {
			if !slices.Contains(args, want) {
				t.Errorf("include %q exclude %q: missing %s", v.include, v.exclude, want)
			}
		}
	}
}

func TestLiveCaptureKeepsScheduledBoundaries(t *testing.T) {
	interfaces, err := liveInterfaces()
	if err != nil || len(interfaces) == 0 {
		t.Skip("no interface discovery available")
	}
	nic := interfaces[0].Name
	t.Setenv("NC_LIVE_INTERFACES", nic)
	for _, rc := range []RuntimeConfig{{}, modelInputs} {
		s := NewServer("127.0.0.1:0", t.TempDir(), nil, "", false, false, false, nil, &rc, false)
		var args []string
		s.liveRunner = func(_ context.Context, a []string, _ string) (func() error, error) {
			args = a
			return nil, errors.New("not started")
		}
		body := fmt.Sprintf(`{"interface":%q,"durationSeconds":30,"retentionMB":2}`, nic)
		s.handleOwnedLiveCapture(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/live-capture", strings.NewReader(body)))
		scheduled := rc.ConnectionSnapshotInterval > 0
		if len(args) == 0 || slices.Contains(args, "-connection-snapshot-strict=true") != scheduled || slices.Contains(args, "-connection-snapshot-interval=2s") != scheduled {
			t.Errorf("scheduled %v: %v", scheduled, args)
		}
	}
}

func TestInProcessAnalysisRecordsModelInputs(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "in.pcap")
	f, err := os.Create(input)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, at := range []int64{0, 1, 3, 6} {
		eth := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}}
		udp := &layers.UDP{SrcPort: 10000, DstPort: 9000}
		_ = udp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload{byte(i)}); err != nil {
			t.Fatal(err)
		}
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1_700_000_000+at, 0), CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}, buf.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	rc := modelInputs
	s := NewServer("127.0.0.1:0", dir, nil, "", false, false, false, nil, &rc, false)
	out := filepath.Join(dir, "out")
	s.runAnalysisInProcess(&AnalysisJob{SessionID: "inputs", InputFile: input, OutputDir: out, IncludeDecoders: "Connection"})

	r, err := NewAuditRecordReader(filepath.Join(out, "Connection.ncap.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.ReadHeader(); err != nil {
		t.Fatal(err)
	}
	var packets []int64
	for {
		c, err := r.NextAs[*types.Connection]()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if c.Checkpoint.GetSnapshotAtNS() <= 0 || c.L2Context == nil || c.PeerHistory == nil {
			t.Fatalf("snapshot %d lacks model inputs: %+v", c.SnapshotSequence, c.Checkpoint)
		}
		packets = append(packets, c.NumPackets64)
	}
	// The first packet, the boundary after two seconds and the one after five,
	// and the end.
	if !slices.Equal(packets, []int64{1, 2, 3, 4}) {
		t.Fatalf("packets per snapshot: %v", packets)
	}
}
