/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package collector

import (
	"fmt"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/types"
)

func TestMidstreamModbusConnectionSnapshotsAreCausal(t *testing.T) {
	wire, path := newBookCapture(t)
	writeMidstreamModbus(wire)

	for _, setup := range []struct {
		workers int
		budget  int64
	}{{1, 0}, {4, 1}} {
		t.Run(fmt.Sprintf("%d/%d", setup.workers, setup.budget), func(t *testing.T) {
			cfg := ultimateCaptureConfig(t.TempDir(), setup.workers, 0)
			cfg.DecoderConfig.IncludeDecoders = "Connection"
			cfg.DecoderConfig.MaxAggregateStateBytes = setup.budget
			cfg.ReassembleConnections = false
			cfg.ConnectionSnapshotPackets = 1
			rows := collectConnections(t, cfg, path)
			if len(rows) < 4 {
				t.Fatalf("snapshots=%d", len(rows))
			}
			var beforeWrite, afterWrite, final *types.Connection
			for _, row := range rows {
				if row.Checkpoint == nil {
					t.Fatal("missing checkpoint")
				}
				switch row.Checkpoint.InputPacketOrdinal {
				case 2:
					if !row.Checkpoint.Final {
						beforeWrite = row
					}
				case 3:
					if !row.Checkpoint.Final {
						afterWrite = row
					}
				}
				if row.Checkpoint.Final {
					final = row
				}
			}
			if beforeWrite == nil || afterWrite == nil || final == nil {
				t.Fatalf("missing causal rows: before=%v after=%v final=%v", beforeWrite, afterWrite, final)
			}
			if beforeWrite.Lifecycle == nil || !beforeWrite.Lifecycle.Midstream {
				t.Fatalf("expected midstream observation: %+v", beforeWrite.Lifecycle)
			}
			assertConnModbus(t, beforeWrite, 1, 1, 0, 0, 1, 9)
			assertConnModbus(t, afterWrite, 2, 1, 1, 0, 2, 10)
			assertConnModbus(t, final, 2, 2, 1, 1, 2, 10)
			if beforeWrite.GetICS().GetModbus().GetWriteCount() != 0 || beforeWrite.GetICS().GetModbus().GetExceptionCount() != 0 {
				t.Fatalf("write or exception leaked into snapshot 1: %+v", beforeWrite.ICS)
			}
			if afterWrite.GetICS().GetModbus().GetWriteCount() != 1 || afterWrite.GetICS().GetModbus().GetExceptionCount() != 0 {
				t.Fatalf("snapshot 2 should contain the write and not the later exception: %+v", afterWrite.ICS)
			}
		})
	}
}

func writeMidstreamModbus(b *bookCapture) {
	req := modbusFixtureADU(1, []byte{3, 0, 0, 0, 10})
	resp := modbusFixtureADU(1, []byte{3, 2, 0, 1})
	write := modbusFixtureADU(2, []byte{6, 0, 10, 0, 1})
	exc := modbusFixtureADU(2, []byte{0x86, 2})
	b.packet("192.0.2.10", "192.0.2.20", &layers.TCP{SrcPort: 40000, DstPort: 502, Seq: 1000, Ack: 2000, ACK: true, PSH: true, Window: 65535}, string(req), false)
	b.packet("192.0.2.20", "192.0.2.10", &layers.TCP{SrcPort: 502, DstPort: 40000, Seq: 2000, Ack: 1000 + uint32(len(req)), ACK: true, PSH: true, Window: 65535}, string(resp), false)
	b.packet("192.0.2.10", "192.0.2.20", &layers.TCP{SrcPort: 40000, DstPort: 502, Seq: 1000 + uint32(len(req)), Ack: 2000 + uint32(len(resp)), ACK: true, PSH: true, Window: 65535}, string(write), false)
	b.packet("192.0.2.20", "192.0.2.10", &layers.TCP{SrcPort: 502, DstPort: 40000, Seq: 2000 + uint32(len(resp)), Ack: 1000 + uint32(len(req)+len(write)), ACK: true, PSH: true, Window: 65535}, string(exc), false)
}

func modbusFixtureADU(tid uint16, pdu []byte) []byte {
	adu := make([]byte, 7+len(pdu))
	adu[0], adu[1] = byte(tid>>8), byte(tid)
	adu[5] = byte(1 + len(pdu))
	adu[6] = 1
	copy(adu[7:], pdu)
	return adu
}

func assertConnModbus(t *testing.T, row *types.Connection, req, resp, write, exc uint64, unique, span uint32) {
	t.Helper()
	got := row.GetICS().GetModbus()
	if got == nil {
		t.Fatalf("missing ICS on snapshot %d ordinal %d", row.SnapshotSequence, row.GetCheckpoint().GetInputPacketOrdinal())
	}
	ratio := 0.0
	if req > 0 {
		ratio = float64(write) / float64(req)
	}
	if got.RequestCount != req || got.ResponseCount != resp || got.WriteCount != write || got.ExceptionCount != exc ||
		got.UniqueFunctionCodes != unique || got.RegisterSpan != span || got.WriteRatio != ratio {
		t.Fatalf("snapshot %d ordinal %d: %+v", row.SnapshotSequence, row.Checkpoint.InputPacketOrdinal, got)
	}
}
