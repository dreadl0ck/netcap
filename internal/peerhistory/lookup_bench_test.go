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

func fillDenseScanner(tr *Tracker, n int) {
	for i := 0; i < n; i++ {
		tr.ObserveStart(Start{
			At: int64(i+1) * 1e6, Ordinal: uint64(i + 1), Scope: "s",
			SrcIP: "10.0.0.1", DstIP: "10.1." + strconv.Itoa((i/256)%256) + "." + strconv.Itoa(i%256),
			DstPort: strconv.Itoa(1 + i%1024), Proto: []string{"TCP", "UDP"}[i%2],
			ObsID: strconv.Itoa(i),
		})
	}
}

func BenchmarkLookupDenseScanner(b *testing.B) {
	tr := New()
	const n = 20000
	fillDenseScanner(tr, n)
	at := int64(n) * 1e6
	ord := uint64(n)
	id := strconv.Itoa(n - 1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tr.Lookup(id, at, ord)
	}
}

func BenchmarkCaptureDenseScanner(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		tr := New()
		const n = 4000
		for j := 0; j < n; j++ {
			id := strconv.Itoa(j)
			tr.ObserveStart(Start{
				At: int64(j+1) * 1e6, Ordinal: uint64(j + 1), Scope: "s",
				SrcIP: "10.0.0.1", DstIP: "10.1." + strconv.Itoa((j/256)%256) + "." + strconv.Itoa(j%256),
				DstPort: strconv.Itoa(1 + j%1024), Proto: "TCP", ObsID: id,
			})
			_ = tr.Lookup(id, int64(j+1)*1e6, uint64(j+1))
		}
	}
}

func BenchmarkLookupAfterWrap(b *testing.B) {
	tr := newWithLimit(4096)
	const n = 12000
	for i := 0; i < n; i++ {
		tr.ObserveStart(Start{
			At: int64(i+1) * 1e7, Ordinal: uint64(i + 1), Scope: "s",
			SrcIP: "10.0.0.1", DstIP: "10.2." + strconv.Itoa((i/256)%256) + "." + strconv.Itoa(i%256),
			DstPort: "443", Proto: "TCP", ObsID: strconv.Itoa(i),
		})
	}
	id := strconv.Itoa(n - 1)
	at := int64(n) * 1e7
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tr.Lookup(id, at, uint64(n))
	}
}
