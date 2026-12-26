//go:build appstore

package webui

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/dreadl0ck/netcap/types"
)

func TestRecordConnectionSnapshotsInProcess(t *testing.T) {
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
	if err := s.RecordConnectionSnapshots(t.Context(), input, out); err != nil {
		t.Fatal(err)
	}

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
		if c.Checkpoint.GetSnapshotAtNS() <= 0 || c.L2Context == nil || c.PeerHistory == nil || c.DNSContext == nil {
			t.Fatalf("snapshot %d lacks model inputs: %+v", c.SnapshotSequence, c.Checkpoint)
		}
		packets = append(packets, c.NumPackets64)
	}
	// The first packet, the boundary after two seconds and the one after five,
	// and the end.
	if !slices.Equal(packets, []int64{1, 2, 3, 4}) {
		t.Fatalf("packets per snapshot: %v", packets)
	}

	// The filter of the analysis applies, and nothing runs once canceled.
	s.fileBPFFilters[input] = "tcp"
	none := filepath.Join(dir, "none")
	if err := s.RecordConnectionSnapshots(t.Context(), input, none); err != nil {
		t.Fatal(err)
	}
	if r, err := NewAuditRecordReader(filepath.Join(none, "Connection.ncap.gz")); err == nil {
		defer r.Close()
		if _, err = r.ReadHeader(); err == nil {
			if c, err := r.NextAs[*types.Connection](); err == nil {
				t.Fatalf("record past the filter: %v", c)
			}
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.RecordConnectionSnapshots(ctx, input, filepath.Join(dir, "canceled")); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}
