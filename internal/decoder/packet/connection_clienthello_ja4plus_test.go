//go:build ja4plus

package packet

import (
	"testing"

	"github.com/dreadl0ck/netcap/internal/aggregate"
)

// JA4L measures the handshake from the hello's first segment, as the FoxIO
// reference does, also when the hello is reassembled.
func TestJA4LTimesASplitHelloFromItsFirstSegment(t *testing.T) {
	connectionConcurrencySetup(t)
	record := clientHelloRecord(t, "split.example")
	packets := helloSegmentPackets(t, []helloSegment{
		{src: "10.0.0.5", dst: "198.51.100.7", sport: 50002, dport: 443, seq: 1001, payload: record[:1448]},
		{src: "198.51.100.7", dst: "10.0.0.5", sport: 443, dport: 50002, seq: 9000},
		{src: "10.0.0.5", dst: "198.51.100.7", sport: 50002, dport: 443, seq: 2449, payload: record[1448:]},
	})
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		records := runConnections(t, packets, store)
		if len(records) != 1 || records[0].Ja4 == "" || records[0].ClientHelloTimestamp != packets[0].Metadata().Timestamp.UnixNano() {
			t.Fatalf("records %v", records)
		}
	})
}
