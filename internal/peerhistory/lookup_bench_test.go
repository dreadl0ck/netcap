package peerhistory

import (
	"strconv"
	"testing"
)

func BenchmarkLookup(b *testing.B) {
	tr := New()
	for i := 0; i < 4000; i++ {
		tr.ObserveStart(Start{
			At: int64(i) * 1e8, Ordinal: uint64(i + 1), Scope: "s",
			SrcIP: "10.0.0.1", DstIP: "10.0.0." + strconv.Itoa(8+i%16),
			DstPort: "443", Proto: "TCP", ObsID: strconv.Itoa(i),
		})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tr.Lookup("3999", 4000*1e8, 4000)
	}
}
