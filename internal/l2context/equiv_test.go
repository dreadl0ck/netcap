package l2context

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

func compareL2(t *testing.T, got, want Snapshot, label string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %+v want %+v", label, got, want)
	}
}

func TestLookupMatchesOracleCausalEdges(t *testing.T) {
	limit := 32
	got := newWithLimits(limit, limit)
	want := newOracle(limit, limit)
	obs := []Observation{
		{At: 10, Ordinal: 1, Scope: "s", SrcMAC: "02:00:00:00:00:01", DstMAC: "ff:ff:ff:ff:ff:ff", Broadcast: true, ARPOp: 1, ARPSPA: "192.0.2.10", ARPSHA: "02:00:00:00:00:01", SrcIP: "192.0.2.10"},
		{At: 10, Ordinal: 2, Scope: "s", SrcMAC: "02:00:00:00:00:02", ARPOp: 2, Gratuitous: true, ARPSPA: "192.0.2.10", ARPSHA: "02:00:00:00:00:02", SrcIP: "192.0.2.10", DstIP: "192.0.2.20"},
		{At: 9, Ordinal: 3, Scope: "s", SrcMAC: "02:00:00:00:00:03", ARPOp: 1, ARPSPA: "192.0.2.10", ARPSHA: "02:00:00:00:00:03", SrcIP: "192.0.2.11", DstIP: "192.0.2.10"},
		{At: 10 + WindowNS, Ordinal: 4, Scope: "other", Broadcast: true, ARPOp: 2, ARPSPA: "192.0.2.20", ARPSHA: "02:00:00:00:00:04"},
		{At: 10 + WindowNS, Ordinal: 5, Scope: "s", SrcIP: "192.0.2.10", DstIP: "192.0.2.20", SrcMAC: "02:00:00:00:00:01", DstMAC: "02:00:00:00:00:02"},
		{At: 11, Ordinal: 5, Scope: "s", ARPOp: 2, Gratuitous: true, ARPSPA: "0.0.0.0", ARPSHA: "02:00:00:00:00:09"},
		{At: 12, Ordinal: 0, Scope: "s", ARPOp: 1, ARPSPA: "192.0.2.20", ARPSHA: "02:00:00:00:00:05", SrcIP: "192.0.2.20"},
	}
	clocks := []struct {
		at      int64
		ordinal uint64
	}{
		{9, 3}, {10, 1}, {10, 2}, {10, 0}, {11, 5}, {12, 5},
		{10 + WindowNS, 5}, {10 + WindowNS, 4}, {9 + WindowNS, 3},
		{10 + WindowNS + 1, 5},
	}
	for i, ob := range obs {
		got.Observe(ob)
		want.Observe(ob)
		for _, c := range clocks {
			label := fmt.Sprintf("after %d at=%d ord=%d", i, c.at, c.ordinal)
			compareL2(t, got.Lookup("s", "192.0.2.10", "192.0.2.20", "02:00:00:00:00:01", "02:00:00:00:00:02", c.at, c.ordinal),
				want.Lookup("s", "192.0.2.10", "192.0.2.20", "02:00:00:00:00:01", "02:00:00:00:00:02", c.at, c.ordinal), label)
		}
	}
}

func TestLookupMatchesOracleAfterEviction(t *testing.T) {
	limit := 16
	got := newWithLimits(limit, limit)
	want := newOracle(limit, limit)
	for i := 0; i < limit+9; i++ {
		mac := fmt.Sprintf("02:00:00:00:00:%02x", i%7+1)
		ob := Observation{
			At: int64(i+1) * 1e9, Ordinal: uint64(i + 1), Scope: "s",
			SrcMAC: mac, DstMAC: "ff:ff:ff:ff:ff:ff", Broadcast: i%2 == 0,
			SrcIP: "192.0.2.10", DstIP: "192.0.2.20",
			ARPOp: 1, ARPSPA: "192.0.2.10", ARPSHA: mac,
		}
		got.Observe(ob)
		want.Observe(ob)
	}
	if !got.Lookup("s", "192.0.2.10", "192.0.2.20", "02:00:00:00:00:01", "", int64(limit+9)*1e9, uint64(limit+9)).Incomplete {
		t.Fatal("expected incomplete after MaxEvents eviction")
	}
	for _, at := range []int64{1e9, 5e9, 16e9, 20e9, int64(limit+9) * 1e9} {
		for _, ord := range []uint64{0, 1, 8, 16, uint64(limit + 9)} {
			compareL2(t,
				got.Lookup("s", "192.0.2.10", "192.0.2.20", "02:00:00:00:00:01", "02:00:00:00:00:02", at, ord),
				want.Lookup("s", "192.0.2.10", "192.0.2.20", "02:00:00:00:00:01", "02:00:00:00:00:02", at, ord),
				fmt.Sprintf("evicted at=%d ord=%d", at, ord))
		}
	}
}

func TestLookupMatchesOracleRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	limit := 64
	got := newWithLimits(limit, limit)
	want := newOracle(limit, limit)
	macs := []string{"02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03", "AA:BB:CC:DD:EE:FF"}
	ips := []string{"192.0.2.10", "192.0.2.20", "192.0.2.30", ""}
	scopes := []string{"s", "t"}
	for i := 0; i < 200; i++ {
		at := int64(rng.Intn(400)) * 1e9
		if rng.Intn(5) == 0 {
			at = int64(rng.Intn(50)) * 1e9
		}
		ob := Observation{
			At: at, Ordinal: uint64(rng.Intn(80)), Scope: scopes[rng.Intn(len(scopes))],
			SrcMAC: macs[rng.Intn(len(macs))], DstMAC: macs[rng.Intn(len(macs))],
			SrcIP: ips[rng.Intn(len(ips))], DstIP: ips[rng.Intn(len(ips))],
			Broadcast: rng.Intn(4) == 0, Gratuitous: rng.Intn(5) == 0,
		}
		if rng.Intn(2) == 0 {
			ob.ARPOp = uint16(1 + rng.Intn(2))
			ob.ARPSPA = ips[rng.Intn(len(ips)-1)]
			ob.ARPSHA = macs[rng.Intn(len(macs))]
		}
		got.Observe(ob)
		want.Observe(ob)
		atQ := int64(rng.Intn(450)) * 1e9
		ordQ := uint64(rng.Intn(90))
		scope := scopes[rng.Intn(len(scopes))]
		srcIP, dstIP := ips[rng.Intn(len(ips))], ips[rng.Intn(len(ips))]
		srcMAC, dstMAC := macs[rng.Intn(len(macs))], macs[rng.Intn(len(macs))]
		compareL2(t,
			got.Lookup(scope, srcIP, dstIP, srcMAC, dstMAC, atQ, ordQ),
			want.Lookup(scope, srcIP, dstIP, srcMAC, dstMAC, atQ, ordQ),
			fmt.Sprintf("random step %d", i))
	}
}

func TestWindowBoundaryAndOrdinalTies(t *testing.T) {
	got := New()
	want := newOracle(MaxEvents, MaxBindings)
	ob := Observation{At: 100, Ordinal: 4, Scope: "s", Broadcast: true, ARPOp: 2, ARPSPA: "10.0.0.1", ARPSHA: "02:00:00:00:00:01", SrcIP: "10.0.0.1"}
	got.Observe(ob)
	want.Observe(ob)
	for _, c := range []struct {
		at      int64
		ordinal uint64
	}{
		{100, 3}, {100, 4}, {100, 5}, {100, 0},
		{100 + WindowNS, 4}, {99 + WindowNS, 4}, {101 + WindowNS, 4},
	} {
		compareL2(t, got.Lookup("s", "10.0.0.1", "10.0.0.2", "02:00:00:00:00:01", "", c.at, c.ordinal),
			want.Lookup("s", "10.0.0.1", "10.0.0.2", "02:00:00:00:00:01", "", c.at, c.ordinal),
			fmt.Sprintf("boundary at=%d ord=%d", c.at, c.ordinal))
	}
}

func TestLookupPerformanceAfterCap(t *testing.T) {
	tr := New()
	const observations = 100000
	const lookups = 50000
	start := time.Now()
	for i := 0; i < observations; i++ {
		mac := fmt.Sprintf("02:00:00:00:%02x:%02x", (i/256)%256, i%256)
		ip := fmt.Sprintf("10.%d.%d.%d", (i/65536)%256, (i/256)%256, i%256)
		tr.Observe(Observation{
			At: int64(i+1) * 1e7, Ordinal: uint64(i + 1), Scope: "s",
			SrcMAC: mac, DstMAC: "02:00:00:00:00:ff",
			SrcIP: ip, DstIP: "10.9.0.1",
			Broadcast: i%17 == 0,
			ARPOp:     1, ARPSPA: ip, ARPSHA: mac,
		})
	}
	observeElapsed := time.Since(start)
	start = time.Now()
	var sink uint32
	for i := 0; i < lookups; i++ {
		idx := observations - 1 - (i % 1000)
		ip := fmt.Sprintf("10.%d.%d.%d", (idx/65536)%256, (idx/256)%256, idx%256)
		mac := fmt.Sprintf("02:00:00:00:%02x:%02x", (idx/256)%256, idx%256)
		snap := tr.Lookup("s", ip, "10.9.0.1", mac, "02:00:00:00:00:ff", int64(observations)*1e7, uint64(observations))
		sink += snap.SrcARP300s + snap.SrcMACsPerIP + snap.Broadcast300s
	}
	lookupElapsed := time.Since(start)
	if observeElapsed > 2*time.Second {
		t.Fatalf("observe %d events took %s, want < 2s", observations, observeElapsed)
	}
	if lookupElapsed > 2*time.Second {
		t.Fatalf("lookup %d times took %s, want < 2s", lookups, lookupElapsed)
	}
	if sink == 0 {
		t.Fatal("expected non-zero lookup sink")
	}
	t.Logf("l2 observe %d: %s; lookup %d: %s", observations, observeElapsed, lookups, lookupElapsed)
}
