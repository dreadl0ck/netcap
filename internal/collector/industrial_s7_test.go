package collector

import (
	"encoding/binary"
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

func TestIndustrialS7Transfers(t *testing.T) {
	b, path := newBookCapture(t)
	tpkt := func(p []byte) bookMessage {
		wire := append([]byte{3, 0, 0, 0, 2, 0xf0, 0x80}, p...)
		binary.BigEndian.PutUint16(wire[2:], uint16(len(wire)))
		return bookMessage{server: true, text: string(wire)}
	}
	unit := func(seq, ref, more byte, data []byte) bookMessage {
		// CPU Read SZL response, extended userdata parameter and octet-string value.
		p := industrialHex(t, "320700000001000c0000000112081284010000000000ff090000")
		p[17], p[18], p[19] = seq, ref, more
		binary.BigEndian.PutUint16(p[8:], uint16(len(data)+4))
		binary.BigEndian.PutUint16(p[24:], uint16(len(data)))
		return tpkt(append(p, data...))
	}
	value := append(industrialHex(t, "00110002001c00010001"), make([]byte, 26)...)
	const src, dst = "192.0.2.1", "192.0.2.2"
	times := b.conversation(src, dst, 41010, 102, false,
		unit(1, 3, 1, value[:4]), unit(2, 4, 1, value[:3]),
		unit(1, 3, 0, value[4:]), unit(2, 5, 1, value[:5]), unit(2, 5, 0, value[5:]),
		unit(3, 3, 1, value[:4]))
	plus := b.conversation(src, dst, 41011, 102, false,
		tpkt(industrialHex(t, "7202000b3200000542000000023400")),
		tpkt(industrialHex(t, "72fe001000000000000001f40000000000000000")),
		tpkt(industrialHex(t, "72020002ccdd72020000")))
	out := runVoIP(t, path, "S7Comm", 2)
	rows := bookRecords(t, out, "S7Comm", func() *types.S7Comm { return new(types.S7Comm) })
	seen := map[int64]string{}
	for _, r := range rows {
		a := r.Assembly
		if a == nil || a.FirstTimestamp != r.Timestamp || r.SrcIP != dst || r.DstIP != src || r.SrcPort != 102 {
			t.Fatalf("lost transfer provenance: %v", r)
		}
		if a.Status == "pending" {
			continue
		}
		if _, exists := seen[r.Timestamp]; exists {
			t.Fatalf("duplicate terminal record at %d: %v", r.Timestamp, r)
		}
		switch r.Timestamp {
		case times[0], times[3]:
			if a.Status != "complete" || a.Pieces != 2 || r.SZLID != 0x11 || r.SZLIndex != 2 || r.SZLRecords != 1 {
				t.Fatalf("joined SZL: %v", r)
			}
		case times[1], times[5]:
			if a.Status != "incomplete" || r.SZLRecords != 0 || r.Timestamp == times[1] && a.Reason != "userdata transfer replaced" || r.Timestamp == times[5] && a.Reason != "EOF" {
				t.Fatalf("abandoned transfer: %v", r)
			}
		case plus[0]:
			if a.Status != "complete" || a.Pieces != 2 || r.S7PlusFunction != 0x542 || r.DataLength != 3 {
				t.Fatalf("joined S7-plus: %v", r)
			}
		case plus[1]:
			if a.Status != "complete" || r.MessageType != 0xfe || r.S7PlusFunction != 0 {
				t.Fatalf("system event: %v", r)
			}
		default:
			t.Fatalf("unexpected transfer: %v", r)
		}
		seen[r.Timestamp] = a.Status
	}
	if len(seen) != 6 {
		t.Fatalf("terminal records: %v", seen)
	}
}

// Replies of a Siemens IM151-8 PN/DP CPU to SZL 0x0011 and 0x001C, the second in two parts.
const (
	s7ModuleReply = "0300009902f080320700001100000c007c000112081284010200000000ff09007800110000001c0004000136455337203135312d38414230312d304142302000c000030001000636455337203135312d38414230312d304142302000c0000300010007202020202020202020202020202020202020202000c0560302060081426f6f74204c6f61646572202020202020202020000041200909"
	s7NamesFirst  = "030000f702f080320700001400000c00da000112081284010206010000ff0900d6001c00000022000a0001494d3135312d382d4350550000000000000000000000000000000000000000000002494d3135312d3820504e2f4450204350550000000000000000000000000000000003000000000000000000000000000000000000000000000000000000000000000000044f726967696e616c205369656d656e732045717569706d656e7400000000000000055320432d433654573734383832303132000000000000000000000000000000000007494d3135312d3820504e2f4450204350550000000000000000000000000000000008"
	s7NamesLast   = "030000a702f080320700001500000c008a000112081284010206000000ff0900864d4d4320323930304643314100000000000000000000000000000000000000000009002af60000010000000000000000000000000000000000000000000000000000000a0000000000000000000000000000000000000000000000000000000000000000000b0000000000000000000000000000000000000000000000000000000000000000"
)

func TestS7ModuleIdentification(t *testing.T) {
	b, path := newBookCapture(t)
	reply := func(s string) bookMessage { return bookMessage{server: true, text: string(industrialHex(t, s))} }
	module, first := reply(s7ModuleReply), reply(s7NamesFirst)
	b.conversation("192.0.2.1", "192.0.2.2", 41020, 102, false, module, first, reply(s7NamesLast))
	// The first part alone names nothing: the transfer never completes.
	b.conversation("192.0.2.1", "192.0.2.3", 41021, 102, false, first)
	out := runVoIP(t, path, "S7Comm", 2)

	type identity struct{ order, firmware, cpu, module, serial string }
	got := map[string][]identity{}
	for _, r := range bookRecords(t, out, "S7Comm", func() *types.S7Comm { return new(types.S7Comm) }) {
		if id := (identity{r.OrderNumber, r.FirmwareVersion, r.CPUType, r.ModuleTypeName, r.PLCSerialNumber}); id != (identity{}) {
			got[r.SrcIP] = append(got[r.SrcIP], id)
		}
	}
	want := []identity{
		{order: "6ES7 151-8AB01-0AB0", firmware: "3.2.6"},
		{cpu: "IM151-8 PN/DP CPU", module: "IM151-8 PN/DP CPU", serial: "S C-C6TW74882012"},
	}
	if len(got) != 1 || len(got["192.0.2.2"]) != 2 || got["192.0.2.2"][0] != want[0] || got["192.0.2.2"][1] != want[1] {
		t.Fatalf("identification = %+v, want %+v", got, want)
	}
}
