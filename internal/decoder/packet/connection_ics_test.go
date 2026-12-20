/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package packet

import (
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/types"
)

func TestMidstreamModbusSummariesOnSnapshots(t *testing.T) {
	connectionConcurrencySetup(t)
	EnableInitialSnapshots(true)
	t.Cleanup(func() { EnableInitialSnapshots(false) })

	pkts := midstreamModbusPackets(t)
	for _, p := range pkts[:2] {
		handlePacket(p)
	}
	w := &connectionTestWriter{}
	d := &Decoder{Writer: w, Checkpoint: &types.ConnectionCheckpoint{Reason: "packets"}}
	if _, err := writeInitialSnapshots(d); err != nil {
		t.Fatal(err)
	}
	connectionDecoder.FlushState(d)
	if len(w.records) == 0 {
		t.Fatal("missing scheduled snapshot")
	}
	first := lastICS(t, w.records)
	assertModbus(t, first, 1, 1, 0, 0, 1, 9)

	for _, p := range pkts[2:] {
		handlePacket(p)
	}
	connectionDecoder.FlushState(d)
	final := lastICS(t, w.records)
	assertModbus(t, final, 2, 2, 1, 1, 2, 10)
	if first.WriteCount != 0 || first.ExceptionCount != 0 {
		t.Fatalf("later write/exception leaked into earlier snapshot: %+v", first)
	}
}

func TestModbusSummaryIgnoresRetransmissionAndJoinsSplitADU(t *testing.T) {
	connectionConcurrencySetup(t)
	req := modbusADU(1, []byte{3, 0, 0, 0, 10})
	handlePacket(modbusTCPPacket(t, false, 1000, req[:5], time.Unix(1700000000, 0)))
	handlePacket(modbusTCPPacket(t, false, 1005, req[5:], time.Unix(1700000000, 1000)))
	handlePacket(modbusTCPPacket(t, false, 1000, req, time.Unix(1700000000, 2000)))
	conn := onlyConnection(t)
	got := conn.GetICS().GetModbus()
	assertModbus(t, got, 1, 0, 0, 0, 1, 9)
}

func TestICSStorageRoundTrip(t *testing.T) {
	connectionConcurrencySetup(t)
	for _, p := range midstreamModbusPackets(t) {
		handlePacket(p)
	}
	conn := onlyLiveConnection(t)
	wire, err := marshalConnection(conn)
	if err != nil {
		t.Fatal(err)
	}
	got, err := unmarshalConnection(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.ics == nil || conn.ics == nil || got.ics.req != conn.ics.req || got.ics.write != conn.ics.write || string(got.ics.dirs[0].buf) != string(conn.ics.dirs[0].buf) {
		t.Fatalf("ICS state lost across storage: %+v vs %+v", got.ics, conn.ics)
	}
}

func midstreamModbusPackets(t *testing.T) []gopacket.Packet {
	t.Helper()
	base := time.Unix(1700000000, 0)
	return []gopacket.Packet{
		modbusTCPPacket(t, false, 1000, modbusADU(1, []byte{3, 0, 0, 0, 10}), base),
		modbusTCPPacket(t, true, 2000, modbusADU(1, []byte{3, 2, 0, 1}), base.Add(time.Millisecond)),
		modbusTCPPacket(t, false, 1012, modbusADU(2, []byte{6, 0, 10, 0, 1}), base.Add(2*time.Millisecond)),
		modbusTCPPacket(t, true, 2012, modbusADU(2, []byte{0x86, 2}), base.Add(3*time.Millisecond)),
	}
}

func modbusADU(tid uint16, pdu []byte) []byte {
	adu := make([]byte, 7+len(pdu))
	adu[0], adu[1] = byte(tid>>8), byte(tid)
	adu[5] = byte(1 + len(pdu))
	adu[6] = 1
	copy(adu[7:], pdu)
	return adu
}

func modbusTCPPacket(t *testing.T, reply bool, seq uint32, payload []byte, ts time.Time) gopacket.Packet {
	t.Helper()
	src, dst, sport, dport := "192.0.2.10", "192.0.2.20", layers.TCPPort(40000), layers.TCPPort(502)
	if reply {
		src, dst, sport, dport = dst, src, dport, sport
	}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: seq, Ack: 1, ACK: true, PSH: true, Window: 65535}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	p := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	p.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}
	return p
}

func lastICS(t *testing.T, rows []*types.Connection) *types.ConnectionModbus {
	t.Helper()
	for i := len(rows) - 1; i >= 0; i-- {
		if m := rows[i].GetICS().GetModbus(); m != nil {
			return m
		}
	}
	t.Fatal("no ICS Modbus summary")
	return nil
}

func assertModbus(t *testing.T, got *types.ConnectionModbus, req, resp, write, exc uint64, unique, span uint32) {
	t.Helper()
	if got == nil {
		t.Fatal("missing Modbus summary")
	}
	ratio := 0.0
	if req > 0 {
		ratio = float64(write) / float64(req)
	}
	if got.RequestCount != req || got.ResponseCount != resp || got.WriteCount != write || got.ExceptionCount != exc ||
		got.UniqueFunctionCodes != unique || got.RegisterSpan != span || got.WriteRatio != ratio {
		t.Fatalf("Modbus summary %+v, want req=%d resp=%d write=%d exc=%d unique=%d span=%d ratio=%v", got, req, resp, write, exc, unique, span, ratio)
	}
}

func onlyConnection(t *testing.T) *types.Connection {
	t.Helper()
	return onlyLiveConnection(t).Connection
}

func onlyLiveConnection(t *testing.T) *connection {
	t.Helper()
	conns.Lock()
	defer conns.Unlock()
	if len(conns.Items) != 1 {
		t.Fatalf("connections=%d", len(conns.Items))
	}
	for _, c := range conns.Items {
		return c
	}
	return nil
}
