/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package packet

import (
	"testing"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

type discardConnectionWriter struct{}

func (discardConnectionWriter) Write(proto.Message) error    { return nil }
func (discardConnectionWriter) WriteHeader(types.Type) error { return nil }
func (discardConnectionWriter) Flush() error                 { return nil }
func (discardConnectionWriter) Close(int64) (string, int64)  { return "", 0 }

func snapshotBenchmarkDecoder() *Decoder {
	return &Decoder{
		Writer:     discardConnectionWriter{},
		Checkpoint: &types.ConnectionCheckpoint{Reason: "interval", HasWatermark: true, WatermarkNS: 1, SnapshotAtNS: 1, AvailableInputPacketOrdinal: 1},
	}
}

func snapshotBenchmarkKeys() []string {
	keys := make([]string, 0, len(conns.Items))
	for ident := range conns.Items {
		keys = append(keys, ident)
	}
	return keys
}

func BenchmarkSortConnectionKeys(b *testing.B) {
	for _, n := range []int{1024, 16384} {
		b.Run(itoaBench(n), func(b *testing.B) {
			connectionBenchmarkSetup(b)
			packets := connectionBenchmarkPackets(b, n)
			for _, p := range packets {
				handlePacket(p)
			}
			d := snapshotBenchmarkDecoder()
			base := snapshotBenchmarkKeys()
			if len(base) != n {
				b.Fatalf("warmed %d connections, want %d", len(base), n)
			}
			keys := make([]string, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				copy(keys, base)
				sortConnectionKeys(d, keys)
			}
		})
	}
}

func BenchmarkFlushCurrentState(b *testing.B) {
	for _, mode := range []struct {
		name   string
		limit  int64
		dirty  int
		connsN int
	}{
		{name: "MemoryIdle", limit: 0, dirty: 0, connsN: 8192},
		{name: "MemoryFewDirty", limit: 0, dirty: 64, connsN: 8192},
		{name: "MemoryAllDirty", limit: 0, dirty: 8192, connsN: 8192},
		{name: "SpillIdle", limit: 2048, dirty: 0, connsN: 2048},
		{name: "SpillFewDirty", limit: 2048, dirty: 32, connsN: 2048},
	} {
		b.Run(mode.name, func(b *testing.B) {
			connectionBenchmarkSetup(b)
			if mode.limit > 0 {
				store, err := aggregate.Open(b.TempDir(), mode.limit, nil)
				if err != nil {
					b.Fatal(err)
				}
				conf.AggregateStore = store
				b.Cleanup(func() {
					conf.AggregateStore = nil
					_ = store.Close()
				})
			}
			packets := connectionBenchmarkPackets(b, mode.connsN)
			for _, p := range packets {
				handlePacket(p)
			}
			d := snapshotBenchmarkDecoder()
			if got := connectionDecoder.FlushState(d); got != int64(mode.connsN) {
				b.Fatalf("warmup flush %d, want %d", got, mode.connsN)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if mode.dirty > 0 {
					b.StopTimer()
					for _, p := range packets[:mode.dirty] {
						handlePacket(p)
					}
					b.StartTimer()
				}
				if got := connectionDecoder.FlushState(d); got != int64(mode.dirty) {
					b.Fatalf("flush wrote %d, want %d", got, mode.dirty)
				}
			}
		})
	}
}

func itoaBench(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
