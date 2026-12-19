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
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

func TestSortConnectionKeysMatchesCheckpointOrder(t *testing.T) {
	connectionConcurrencySetup(t)
	packets := connectionBenchmarkPackets(t, 32)
	for _, p := range packets {
		handlePacket(p)
	}

	d := &Decoder{Checkpoint: &types.ConnectionCheckpoint{Reason: "interval"}}
	sorted := snapshotBenchmarkKeys()
	sortConnectionKeys(d, sorted)

	want := snapshotBenchmarkKeys()
	order := make(map[string]string, len(want))
	for _, key := range want {
		c := conns.Items[key]
		if c.archived {
			baseKey := key[:strings.LastIndexByte(key, '/')]
			order[key] = connectionHistoryKey(connectionHistoryPrefix(baseKey), c.startedAt, c.generation)
		} else {
			order[key] = connectionCurrentKey(key)
		}
	}
	sort.Slice(want, func(i, j int) bool { return order[want[i]] < order[want[j]] })
	if fmt.Sprint(sorted) != fmt.Sprint(want) {
		t.Fatalf("checkpoint order\ngot  %v\nwant %v", sorted, want)
	}

	plain := snapshotBenchmarkKeys()
	sortConnectionKeys(&Decoder{}, plain)
	wantPlain := snapshotBenchmarkKeys()
	sort.Strings(wantPlain)
	if fmt.Sprint(plain) != fmt.Sprint(wantPlain) {
		t.Fatalf("plain order\ngot  %v\nwant %v", plain, wantPlain)
	}
}

func TestIncrementalSnapshotFlushMatchesMemoryAndSpill(t *testing.T) {
	connectionConcurrencySetup(t)
	packets := connectionBenchmarkPackets(t, 24)
	run := func(store *aggregate.Store) []*types.Connection {
		conf.AggregateStore = nil
		ResetConnections()
		EnableInitialSnapshots(true)
		conf.AggregateStore = store
		w := &connectionTestWriter{}
		d := &Decoder{Writer: w, Checkpoint: &types.ConnectionCheckpoint{Reason: "interval", HasWatermark: true, WatermarkNS: 1, SnapshotAtNS: 1, AvailableInputPacketOrdinal: 1}}
		for i, p := range packets {
			handlePacket(p)
			if i%6 == 5 {
				if _, err := writeInitialSnapshots(d); err != nil {
					t.Fatal(err)
				}
				connectionDecoder.FlushState(d)
				d.Checkpoint.SnapshotAtNS++
				d.Checkpoint.AvailableInputPacketOrdinal++
			}
		}
		handlePacket(packets[0])
		handlePacket(packets[7])
		if _, err := writeInitialSnapshots(d); err != nil {
			t.Fatal(err)
		}
		connectionDecoder.FlushState(d)
		if err := connectionDecoder.DeInit(d); err != nil {
			t.Fatal(err)
		}
		EnableInitialSnapshots(false)
		return w.records
	}

	want := run(nil)
	if len(want) == 0 {
		t.Fatal("memory snapshots produced no rows")
	}
	for _, limit := range []int64{1, 2048, 1 << 20} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			store, err := aggregate.Open(t.TempDir(), limit, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			defer func() { conf.AggregateStore = nil }()
			got := run(store)
			if len(got) != len(want) {
				t.Fatalf("records=%d, want %d", len(got), len(want))
			}
			for i := range got {
				if !proto.Equal(got[i], want[i]) {
					t.Fatalf("snapshot %d differs\ngot: %s\nwant: %s", i, got[i], want[i])
				}
			}
		})
	}
}

func TestIdleSnapshotFlushWritesNothing(t *testing.T) {
	connectionConcurrencySetup(t)
	packets := connectionBenchmarkPackets(t, 8)
	for _, limit := range []int64{0, 2048} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			conf.AggregateStore = nil
			ResetConnections()
			if limit > 0 {
				store, err := aggregate.Open(t.TempDir(), limit, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				conf.AggregateStore = store
				defer func() { conf.AggregateStore = nil }()
			}
			for _, p := range packets {
				handlePacket(p)
			}
			w := &connectionTestWriter{}
			d := &Decoder{Writer: w, Checkpoint: &types.ConnectionCheckpoint{Reason: "interval"}}
			if got := connectionDecoder.FlushState(d); got != 8 {
				t.Fatalf("first flush %d", got)
			}
			if got := connectionDecoder.FlushState(d); got != 0 {
				t.Fatalf("idle flush rewrote %d", got)
			}
			handlePacket(packets[3])
			if got := connectionDecoder.FlushState(d); got != 1 {
				t.Fatalf("dirty flush %d", got)
			}
		})
	}
}
