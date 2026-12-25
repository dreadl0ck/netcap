package peerhistory

import (
	"fmt"
	"math/rand"
	"testing"
)

func compareLookupPaths(t *testing.T, tr *Tracker, oracle *oracleTracker, id string, at int64, ordinal uint64, label string) {
	t.Helper()
	got := tr.Lookup(id, at, ordinal)
	ref := tr.lookupReference(id, at, ordinal)
	comparePeer(t, got, ref, label+" reference")
	if oracle != nil {
		comparePeer(t, got, oracle.Lookup(id, at, ordinal), label+" oracle")
	}
}

func TestLookupMatchesReferenceDenseScanner(t *testing.T) {
	limit := 4096
	got := newWithLimit(limit)
	want := newOracle(limit)
	const n = 2500
	ids := make([]string, n)
	for i := 0; i < n; i++ {
		s := Start{
			At: int64(i+1) * 1e6, Ordinal: uint64(i + 1), Scope: "s",
			SrcIP: "10.0.0.1", DstIP: fmt.Sprintf("10.8.%d.%d", (i/256)%256, i%256),
			DstPort: fmt.Sprintf("%d", 1+i%512), Proto: []string{"TCP", "UDP"}[i%2],
			ObsID: fmt.Sprintf("scan%d", i),
		}
		if i%17 == 0 {
			s.SNI = "scan.example"
		}
		got.ObserveStart(s)
		want.ObserveStart(s)
		ids[i] = s.ObsID
		if i%64 == 0 || i == n-1 {
			compareLookupPaths(t, got, want, s.ObsID, s.At, s.Ordinal, fmt.Sprintf("dense live %d", i))
			compareLookupPaths(t, got, want, ids[0], s.At, s.Ordinal, fmt.Sprintf("dense first at %d", i))
		}
	}
	// Repeat visits to earlier peers after the 300s window has moved.
	for i := 0; i < 40; i++ {
		s := Start{
			At: int64(n+i+1)*1e6 + WindowNS, Ordinal: uint64(n + i + 1), Scope: "s",
			SrcIP: "10.0.0.1", DstIP: fmt.Sprintf("10.8.%d.%d", (i/256)%256, i%256),
			DstPort: "443", Proto: "TCP", ObsID: fmt.Sprintf("revisit%d", i),
		}
		got.ObserveStart(s)
		want.ObserveStart(s)
		compareLookupPaths(t, got, want, s.ObsID, s.At, s.Ordinal, fmt.Sprintf("revisit %d", i))
	}
}

func TestLookupMatchesReferenceOutOfOrder(t *testing.T) {
	limit := 128
	got := newWithLimit(limit)
	want := newOracle(limit)
	starts := []Start{
		{At: 50e9, Ordinal: 1, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "443", Proto: "TCP", ObsID: "late-first"},
		{At: 10e9, Ordinal: 2, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.9", DstPort: "80", Proto: "TCP", ObsID: "early-second"},
		{At: 10e9, Ordinal: 3, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "443", Proto: "TCP", ObsID: "same-ts"},
		{At: 5e9, Ordinal: 4, Scope: "s", SrcIP: "10.0.0.2", DstIP: "10.0.0.8", DstPort: "443", Proto: "UDP", ObsID: "other-src"},
		{At: 400e9, Ordinal: 5, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "", Proto: "", ObsID: "empty-port"},
		{At: 20e9, Ordinal: 0, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.10", DstPort: "53", Proto: "UDP", ObsID: "zero-ord", SNI: "z.example"},
	}
	for _, s := range starts {
		got.ObserveStart(s)
		want.ObserveStart(s)
	}
	got.NoteSNI("late-first", "late.example")
	want.NoteSNI("late-first", "late.example")

	clocks := []struct {
		at      int64
		ordinal uint64
	}{
		{5e9, 4}, {10e9, 2}, {10e9, 3}, {10e9, 0}, {20e9, 6}, {50e9, 1}, {50e9, 5},
		{50e9 + WindowNS, 9}, {400e9, 5}, {400e9, 0}, {410e9, 9},
	}
	ids := []string{"late-first", "early-second", "same-ts", "other-src", "empty-port", "zero-ord", "missing"}
	for _, id := range ids {
		for _, c := range clocks {
			compareLookupPaths(t, got, want, id, c.at, c.ordinal, fmt.Sprintf("ooo %s at=%d ord=%d", id, c.at, c.ordinal))
		}
	}
}

func TestLookupMatchesReferenceWraparound(t *testing.T) {
	limit := 64
	got := newWithLimit(limit)
	want := newOracle(limit)
	for i := 0; i < limit*3; i++ {
		s := Start{
			At: int64(i) * 2e9, Ordinal: uint64(i + 1), Scope: "s",
			SrcIP: fmt.Sprintf("10.0.0.%d", 1+i%3), DstIP: fmt.Sprintf("10.0.1.%d", i%11),
			DstPort: []string{"80", "443", "53"}[i%3], Proto: []string{"TCP", "UDP"}[i%2],
			ObsID: fmt.Sprintf("w%d", i),
		}
		if i%5 == 0 {
			s.SNI = "wrap.example"
		}
		got.ObserveStart(s)
		want.ObserveStart(s)
		if i%5 == 1 {
			got.NoteSNI(s.ObsID, "wrap.example")
			want.NoteSNI(s.ObsID, "wrap.example")
		}
	}
	if !got.Lookup(fmt.Sprintf("w%d", limit*3-1), int64(limit*3)*2e9, uint64(limit*3)).Incomplete {
		t.Fatal("expected incomplete after wraparound")
	}
	for i := limit * 2; i < limit*3; i++ {
		id := fmt.Sprintf("w%d", i)
		at := int64(i) * 2e9
		compareLookupPaths(t, got, want, id, at, uint64(i+1), id+" live")
		compareLookupPaths(t, got, want, id, at+WindowNS, 0, id+" later")
		compareLookupPaths(t, got, want, fmt.Sprintf("w%d", i-limit), at, uint64(i+1), id+" evicted")
	}
}

func TestLookupMatchesReferenceRandomDense(t *testing.T) {
	rng := rand.New(rand.NewSource(99))
	limit := 512
	got := newWithLimit(limit)
	want := newOracle(limit)
	ids := make([]string, 0, 800)
	for i := 0; i < 700; i++ {
		src := "10.0.0.1"
		if rng.Intn(5) == 0 {
			src = fmt.Sprintf("10.0.0.%d", 2+rng.Intn(3))
		}
		s := Start{
			At: int64(rng.Intn(800)) * 1e9, Ordinal: uint64(rng.Intn(90)), Scope: []string{"s", "t"}[rng.Intn(2)],
			SrcIP: src, DstIP: fmt.Sprintf("10.9.%d.%d", rng.Intn(8), rng.Intn(64)),
			DstPort: []string{"80", "443", "53", "22", ""}[rng.Intn(5)], Proto: []string{"TCP", "UDP", ""}[rng.Intn(3)],
			ObsID: fmt.Sprintf("d%d", i),
		}
		if rng.Intn(4) == 0 {
			s.SNI = []string{"a.example", "b.example"}[rng.Intn(2)]
		}
		got.ObserveStart(s)
		want.ObserveStart(s)
		ids = append(ids, s.ObsID)
		if rng.Intn(5) == 0 {
			got.NoteSNI(s.ObsID, "late.example")
			want.NoteSNI(s.ObsID, "late.example")
		}
		id := ids[rng.Intn(len(ids))]
		at := int64(rng.Intn(900)) * 1e9
		ord := uint64(rng.Intn(100))
		compareLookupPaths(t, got, want, id, at, ord, fmt.Sprintf("random dense %d", i))
	}
}

func TestIDStampWrapAndDistinctCounts(t *testing.T) {
	var s idStamp
	s.reset(4)
	if !s.add(0) || !s.add(3) || s.add(3) || s.n != 2 || !s.has(0) || s.has(1) {
		t.Fatalf("distinct stamp: n=%d has0=%v has1=%v has3=%v", s.n, s.has(0), s.has(1), s.has(3))
	}
	s.cur = ^uint32(0)
	s.reset(4)
	if s.n != 0 || s.has(0) || s.has(3) {
		t.Fatalf("wrapped stamp leaked previous generation: n=%d", s.n)
	}
	if !s.add(1) || s.n != 1 {
		t.Fatalf("stamp after wrap: n=%d", s.n)
	}
}
