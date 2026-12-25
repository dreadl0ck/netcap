package l2context

import "testing"

func BenchmarkLookup(b *testing.B) {
	tr := New()
	for i := 0; i < 4000; i++ {
		tr.Observe(Observation{
			At: int64(i) * 1e8, Ordinal: uint64(i + 1), Scope: "s",
			SrcMAC: "02:00:00:00:00:01", DstMAC: "02:00:00:00:00:02",
			SrcIP: "192.0.2.10", DstIP: "192.0.2.20",
			ARPOp: 2, ARPSPA: "192.0.2.10", ARPSHA: "02:00:00:00:00:01",
		})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tr.Lookup("s", "192.0.2.10", "192.0.2.20", "02:00:00:00:00:01", "02:00:00:00:00:02", 4000*1e8, 4000)
	}
}
