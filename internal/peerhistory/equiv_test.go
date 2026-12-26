package peerhistory

import (
	"fmt"
	"math"
	"math/rand"
	"testing"
	"time"
)

func comparePeer(t *testing.T, got, want Snapshot, label string) {
	t.Helper()
	if !sameSnapshot(got, want) {
		t.Fatalf("%s: got %+v want %+v", label, got, want)
	}
	if got.BeaconIATMeanNS != want.BeaconIATMeanNS && !(math.IsNaN(got.BeaconIATMeanNS) && math.IsNaN(want.BeaconIATMeanNS)) {
		if got.BeaconIATMeanNS != want.BeaconIATMeanNS {
			t.Fatalf("%s: beacon mean got %v want %v", label, got.BeaconIATMeanNS, want.BeaconIATMeanNS)
		}
	}
}

func TestLookupMatchesOracleCausalEdges(t *testing.T) {
	limit := 32
	got := newWithLimit(limit)
	want := newOracle(limit)
	starts := []Start{
		{At: 0, Ordinal: 1, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "443", Proto: "TCP", ObsID: "a"},
		{At: 0, Ordinal: 2, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "443", Proto: "TCP", ObsID: "b", SNI: "c2.example"},
		{At: 10e9, Ordinal: 3, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.9", DstPort: "80", Proto: "TCP", ObsID: "c"},
		{At: 5e9, Ordinal: 4, Scope: "s", SrcIP: "10.0.0.2", DstIP: "10.0.0.8", DstPort: "443", Proto: "UDP", ObsID: "d"},
		{At: 20e9, Ordinal: 3, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "443", Proto: "TCP", ObsID: "e"},
		{At: 20e9, Ordinal: 5, Scope: "other", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "443", Proto: "TCP", ObsID: "f"},
		{At: 30e9, Ordinal: 0, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "53", Proto: "UDP", ObsID: "g"},
	}
	for _, s := range starts {
		got.ObserveStart(s)
		want.ObserveStart(s)
	}
	got.NoteSNI("a", "c2.example")
	want.NoteSNI("a", "c2.example")
	got.NoteSNI("c", "late.example")
	want.NoteSNI("c", "late.example")
	got.ObserveStart(starts[0])
	want.ObserveStart(starts[0])

	ids := []string{"a", "b", "c", "d", "e", "f", "g", "missing"}
	clocks := []struct {
		at      int64
		ordinal uint64
	}{{0, 1}, {0, 2}, {5e9, 4}, {10e9, 3}, {10e9, 0}, {20e9, 3}, {20e9, 5}, {30e9, 5}, {30e9, 0}, {40e9, 9}}
	for _, id := range ids {
		for _, c := range clocks {
			comparePeer(t, got.Lookup(id, c.at, c.ordinal), want.Lookup(id, c.at, c.ordinal), fmt.Sprintf("%s at=%d ord=%d", id, c.at, c.ordinal))
		}
	}
}

func TestLookupMatchesOracleAfterEviction(t *testing.T) {
	limit := 16
	got := newWithLimit(limit)
	want := newOracle(limit)
	for i := 0; i < limit+11; i++ {
		s := Start{
			At: int64(i) * 1e9, Ordinal: uint64(i + 1), Scope: "s",
			SrcIP: "10.0.0.1", DstIP: fmt.Sprintf("10.0.1.%d", i%4),
			DstPort: "443", Proto: "TCP", ObsID: fmt.Sprintf("o%d", i),
		}
		if i%3 == 0 {
			s.SNI = "beacon.example"
		}
		got.ObserveStart(s)
		want.ObserveStart(s)
		if i%3 == 1 {
			got.NoteSNI(s.ObsID, "beacon.example")
			want.NoteSNI(s.ObsID, "beacon.example")
		}
	}
	if !got.Lookup("o26", 26e9, 27).Incomplete {
		t.Fatal("expected incomplete after eviction")
	}
	if snap := got.Lookup("o0", 26e9, 27); snap.BeaconCount != 0 || snap.SrcStarts300s != 0 {
		t.Fatalf("evicted observation still visible: %+v", snap)
	}
	for i := 11; i < limit+11; i++ {
		id := fmt.Sprintf("o%d", i)
		for _, at := range []int64{int64(i) * 1e9, 20e9, 26e9, int64(i)*1e9 + WindowNS} {
			comparePeer(t, got.Lookup(id, at, uint64(i+1)), want.Lookup(id, at, uint64(i+1)), fmt.Sprintf("%s at=%d", id, at))
			comparePeer(t, got.Lookup(id, at, 0), want.Lookup(id, at, 0), fmt.Sprintf("%s at=%d ord0", id, at))
		}
	}
}

func TestLookupMatchesOracleRandom(t *testing.T) {
	for seed := range int64(100) {
		matchOracle(t, seed, seed%2 == 0)
	}
}

// matchOracle feeds random starts in time order or not. Order decides whether
// lookups may search instead of scan.
func matchOracle(t *testing.T, seed int64, ordered bool) {
	t.Helper()
	rng := rand.New(rand.NewSource(seed))
	limit := 8 + rng.Intn(120)
	var clock int64
	got := newWithLimit(limit)
	want := newOracle(limit)
	ids := make([]string, 0, 200)
	for i := 0; i < 180; i++ {
		s := Start{
			At: int64(rng.Intn(400)) * 1e9, Ordinal: uint64(rng.Intn(60)), Scope: []string{"s", "t"}[rng.Intn(2)],
			SrcIP: fmt.Sprintf("10.0.0.%d", 1+rng.Intn(4)), DstIP: fmt.Sprintf("10.0.1.%d", 1+rng.Intn(4)),
			DstPort: []string{"80", "443", "53"}[rng.Intn(3)], Proto: []string{"TCP", "UDP"}[rng.Intn(2)],
			ObsID: fmt.Sprintf("r%d", i),
		}
		if ordered {
			clock += int64(rng.Intn(9)) * 1e9
			s.At, s.Ordinal = clock, uint64(i+1)
		}
		if rng.Intn(3) == 0 {
			s.SNI = []string{"a.example", "b.example"}[rng.Intn(2)]
		}
		got.ObserveStart(s)
		want.ObserveStart(s)
		ids = append(ids, s.ObsID)
		if rng.Intn(4) == 0 {
			got.NoteSNI(s.ObsID, "late.example")
			want.NoteSNI(s.ObsID, "late.example")
		}
		id := ids[rng.Intn(len(ids))]
		at := int64(rng.Intn(450)) * 1e9
		ord := uint64(rng.Intn(70))
		if ordered {
			at, ord = clock-int64(rng.Intn(3))*1e9, uint64(rng.Intn(i+2))
		}
		comparePeer(t, got.Lookup(id, at, ord), want.Lookup(id, at, ord), fmt.Sprintf("seed %d, step %d", seed, i))
	}
}

func TestLookupPerformanceAfterCap(t *testing.T) {
	tr := New()
	const observations = 100000
	const lookups = 50000
	start := time.Now()
	for i := 0; i < observations; i++ {
		tr.ObserveStart(Start{
			At: int64(i+1) * 1e7, Ordinal: uint64(i + 1), Scope: "s",
			SrcIP:   fmt.Sprintf("10.0.%d.%d", (i/256)%256, i%256),
			DstIP:   fmt.Sprintf("10.1.%d.%d", (i/256)%256, i%256),
			DstPort: "443", Proto: "TCP", ObsID: fmt.Sprintf("o%d", i),
			SNI: "svc.example",
		})
	}
	observeElapsed := time.Since(start)
	start = time.Now()
	var sink uint32
	for i := 0; i < lookups; i++ {
		idx := observations - 1 - (i % 1000)
		snap := tr.Lookup(fmt.Sprintf("o%d", idx), int64(observations)*1e7, uint64(observations))
		sink += snap.BeaconCount + snap.SrcStarts300s + snap.DstStarts300s
	}
	lookupElapsed := time.Since(start)
	if observeElapsed > 2*time.Second {
		t.Fatalf("observe %d starts took %s, want < 2s", observations, observeElapsed)
	}
	if lookupElapsed > 2*time.Second {
		t.Fatalf("lookup %d times took %s, want < 2s", lookups, lookupElapsed)
	}
	if sink == 0 {
		t.Fatal("expected non-zero lookup sink")
	}
	t.Logf("peer observe %d: %s; lookup %d: %s", observations, observeElapsed, lookups, lookupElapsed)
}
