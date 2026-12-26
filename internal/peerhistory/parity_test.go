package peerhistory

import (
	"fmt"
	"math/rand"
	"testing"
)

func compareOracle(t *testing.T, got *Tracker, want *oracleTracker, id string, at int64, ordinal uint64, label string) {
	t.Helper()
	comparePeer(t, got.Lookup(id, at, ordinal), want.Lookup(id, at, ordinal), label)
}

func TestLookupMatchesOracleDenseScanner(t *testing.T) {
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
			compareOracle(t, got, want, s.ObsID, s.At, s.Ordinal, fmt.Sprintf("dense live %d", i))
			compareOracle(t, got, want, ids[0], s.At, s.Ordinal, fmt.Sprintf("dense first at %d", i))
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
		compareOracle(t, got, want, s.ObsID, s.At, s.Ordinal, fmt.Sprintf("revisit %d", i))
	}
}

func TestLookupMatchesOracleOutOfOrder(t *testing.T) {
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
			compareOracle(t, got, want, id, c.at, c.ordinal, fmt.Sprintf("ooo %s at=%d ord=%d", id, c.at, c.ordinal))
		}
	}
}

func TestLookupMatchesOracleWraparound(t *testing.T) {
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
		compareOracle(t, got, want, id, at, uint64(i+1), id+" live")
		compareOracle(t, got, want, id, at+WindowNS, 0, id+" later")
		compareOracle(t, got, want, fmt.Sprintf("w%d", i-limit), at, uint64(i+1), id+" evicted")
	}
}

func TestLookupMatchesOracleRandomDense(t *testing.T) {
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
		compareOracle(t, got, want, id, at, ord, fmt.Sprintf("random dense %d", i))
	}
}

func TestNamesAreFreedWithTheirStarts(t *testing.T) {
	tr := newWithLimit(16)
	for i := range 1000 {
		tr.ObserveStart(Start{At: int64(i), Scope: "s", SrcIP: fmt.Sprintf("src%d", i), DstIP: fmt.Sprintf("dst%d", i), DstPort: fmt.Sprint(i), Proto: "TCP", ObsID: fmt.Sprint(i)})
	}
	if hosts, ports := len(tr.hosts.keys), len(tr.ports.keys); hosts > 2*17 || ports > 17 {
		t.Fatalf("16 stored starts keep %d hosts and %d ports", hosts, ports)
	}
}
