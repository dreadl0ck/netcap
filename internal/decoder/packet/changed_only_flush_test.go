package packet

import (
	"fmt"
	"testing"

	"github.com/dreadl0ck/netcap/internal/aggregate"
)

// A live flush writes only entries updated since the previous flush; the final
// close still writes the complete state.
func TestLiveFlushWritesChangedEntriesOnly(t *testing.T) {
	connectionConcurrencySetup(t)
	t.Cleanup(func() { conf.AggregateStore = nil; ResetHosts(); ResetDeviceProfiles() })
	packets := connectionBenchmarkPackets(t, 3)
	for _, limit := range []int64{0, 2048, 1 << 20} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			conf.AggregateStore = nil
			ResetConnections()
			ResetHosts()
			ResetDeviceProfiles()
			if limit > 0 {
				store, err := aggregate.Open(t.TempDir(), limit, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				conf.AggregateStore = store
				defer func() { conf.AggregateStore = nil }()
			}
			cw, hw, dw := &connectionTestWriter{}, &hostTestWriter{}, &deviceTestWriter{}
			cd, hd, dd := &Decoder{Writer: cw}, &Decoder{Writer: hw}, &Decoder{Writer: dw}
			handle := func(p ...int) {
				for _, i := range p {
					handlePacket(packets[i])
					hostDecoder.Handler(packets[i])
					deviceProfileDecoder.Handler(packets[i])
				}
			}
			flush := func() [3]int64 {
				return [3]int64{connectionDecoder.FlushState(cd), hostDecoder.FlushState(hd), deviceProfileDecoder.FlushState(dd)}
			}
			handle(0, 1, 2)
			// Three flows, four hosts (three sources, one server), one device MAC.
			if got := flush(); got != [3]int64{3, 4, 1} {
				t.Fatalf("first flush %v", got)
			}
			if got := flush(); got != [3]int64{} {
				t.Fatalf("idle flush rewrote %v", got)
			}
			handle(1)
			if got := flush(); got != [3]int64{1, 2, 1} {
				t.Fatalf("flush after one packet %v", got)
			}
			if len(cw.records) != 4 || cw.records[3].SrcIP != packets[1].NetworkLayer().NetworkFlow().Src().String() || cw.records[3].NumPackets != 2 {
				t.Fatalf("changed connection snapshot: %v", cw.records)
			}
			before := [3]int{len(cw.records), len(hw.records), len(dw.records)}
			for _, d := range []struct {
				dec *Decoder
				fn  func(*Decoder) error
			}{{cd, connectionDecoder.DeInit}, {hd, hostDecoder.DeInit}, {dd, deviceProfileDecoder.DeInit}} {
				if err := d.fn(d.dec); err != nil {
					t.Fatal(err)
				}
			}
			if got := [3]int{len(cw.records) - before[0], len(hw.records) - before[1], len(dw.records) - before[2]}; got != [3]int{3, 4, 1} {
				t.Fatalf("final close wrote %v, want the complete state", got)
			}
		})
	}
}
