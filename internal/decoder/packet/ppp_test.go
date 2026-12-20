package packet

import (
	"testing"

	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

type pppTestWriter struct {
	netio.AuditRecordWriter
	records []*types.PPP
}

func (w *pppTestWriter) Write(m proto.Message) error {
	w.records = append(w.records, proto.Clone(m).(*types.PPP))
	return nil
}

// HasPPTPHeader marks PPP carried in PPTP's enhanced GRE. gopacket sets its
// flag for the 0xff03 address/control prefix, which plain HDLC-framed PPP
// links carry too.
func TestHasPPTPHeaderOnlyForGREv1(t *testing.T) {
	oldConfig, oldWriter, oldCount := conf, pppDecoder.writer, pppDecoder.numRecords
	conf = &config.Config{}
	w := &pppTestWriter{}
	pppDecoder.writer = w
	t.Cleanup(func() { conf, pppDecoder.writer, pppDecoder.numRecords = oldConfig, oldWriter, oldCount })

	inner := make([]byte, 20)
	inner[0], inner[2], inner[3], inner[9] = 0x45, 0, 20, 17
	copy(inner[12:], []byte{10, 0, 0, 1, 10, 0, 0, 2})
	ppp := func(addressControl bool) []byte {
		out := []byte{0x00, 0x21}
		if addressControl {
			out = append([]byte{0xff, 0x03}, out...)
		}
		return append(out, inner...)
	}
	gre := func(version byte, protocol uint16, payload []byte) []byte {
		// Key (payload length + call ID) and sequence present, as PPTP sends.
		header := []byte{0x30, version, byte(protocol >> 8), byte(protocol), byte(len(payload) >> 8), byte(len(payload)), 0x12, 0x34, 0, 0, 0, 1}
		return append(header, payload...)
	}
	overIP := func(greBytes []byte) gopacket.Packet {
		eth := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolGRE, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, gopacket.Payload(greBytes)); err != nil {
			t.Fatal(err)
		}
		return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	}
	for _, c := range []struct {
		name string
		p    gopacket.Packet
		want bool
	}{
		{"HDLC-framed PPP link", gopacket.NewPacket(ppp(true), layers.LayerTypePPP, gopacket.Default), false},
		{"PPTP with address/control", overIP(gre(1, 0x880b, ppp(true))), true},
		{"PPTP with compressed address/control", overIP(gre(1, 0x880b, ppp(false))), true},
	} {
		layer := c.p.Layer(layers.LayerTypePPP)
		if layer == nil {
			t.Fatalf("%s: no PPP layer in %v", c.name, c.p)
		}
		w.records = nil
		if err := pppDecoder.Decode(nil, c.p, layer); err != nil {
			t.Fatal(err)
		}
		if len(w.records) != 1 || w.records[0].HasPPTPHeader != c.want || !w.records[0].IsIPv4 {
			t.Fatalf("%s: %v, want HasPPTPHeader %v", c.name, w.records, c.want)
		}
	}
}
