package dnsquery

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

func TestUniqueSubdomainsMatchOracleCausalEdges(t *testing.T) {
	limit := 32
	got := newHostTrackerWithLimit(limit)
	want := newOracleHost(limit)
	events := []struct {
		scope, host, name string
		at                int64
		ordinal           uint64
	}{
		{"s", "192.0.2.10", "aaa.tun.example.com", 1e9, 1},
		{"s", "192.0.2.10", "bbb.tun.example.com", 1e9, 2},
		{"s", "192.0.2.10", "ccc.tun.example.com", 5e8, 3},
		{"s", "192.0.2.11", "ddd.tun.example.com", 2e9, 4},
		{"t", "192.0.2.10", "eee.tun.example.com", 2e9, 5},
		{"s", "192.0.2.10", "example.com", 3e9, 6},
		{"s", "192.0.2.10", "fff.other.test", 3e9, 7},
		{"s", "", "ggg.tun.example.com", 3e9, 8},
		{"s", "192.0.2.10", "hhh.tun.example.com", 1e9 + WindowNS, 9},
	}
	for i, ev := range events {
		got.Observe(ev.scope, ev.host, ev.name, ev.at, ev.ordinal)
		want.Observe(ev.scope, ev.host, ev.name, ev.at, ev.ordinal)
		for _, at := range []int64{5e8, 1e9, 2e9, 3e9, 1e9 + WindowNS, 1e9 + WindowNS + 1} {
			for _, ord := range []uint64{0, 1, 2, 3, 9} {
				g := got.UniqueSubdomains("s", "192.0.2.10", "example.com", at, ord)
				w := want.UniqueSubdomains("s", "192.0.2.10", "example.com", at, ord)
				if g != w {
					t.Fatalf("after %d at=%d ord=%d: got %d want %d", i, at, ord, g, w)
				}
			}
		}
	}
}

func TestUniqueSubdomainsMatchOracleAfterEviction(t *testing.T) {
	limit := 16
	got := newHostTrackerWithLimit(limit)
	want := newOracleHost(limit)
	for i := 0; i < limit+10; i++ {
		name := fmt.Sprintf("h%d.tun.example.com", i)
		got.Observe("s", "192.0.2.10", name, int64(i+1)*1e9, uint64(i+1))
		want.Observe("s", "192.0.2.10", name, int64(i+1)*1e9, uint64(i+1))
	}
	if !got.incomplete || !want.incomplete {
		t.Fatal("expected incomplete after eviction")
	}
	for _, at := range []int64{1e9, 10e9, 16e9, 26e9, 26e9 + WindowNS} {
		for _, ord := range []uint64{0, 1, 10, 26} {
			g := got.UniqueSubdomains("s", "192.0.2.10", "example.com", at, ord)
			w := want.UniqueSubdomains("s", "192.0.2.10", "example.com", at, ord)
			if g != w {
				t.Fatalf("evicted at=%d ord=%d: got %d want %d", at, ord, g, w)
			}
		}
	}
}

func TestUniqueSubdomainsMatchOracleRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(19))
	limit := 40
	got := newHostTrackerWithLimit(limit)
	want := newOracleHost(limit)
	hosts := []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"}
	bases := []string{"example.com", "other.test"}
	for i := 0; i < 160; i++ {
		host := hosts[rng.Intn(len(hosts))]
		base := bases[rng.Intn(len(bases))]
		name := fmt.Sprintf("n%d.%s", rng.Intn(12), base)
		at := int64(rng.Intn(400)) * 1e9
		ord := uint64(rng.Intn(50))
		scope := []string{"s", "t"}[rng.Intn(2)]
		got.Observe(scope, host, name, at, ord)
		want.Observe(scope, host, name, at, ord)
		qAt := int64(rng.Intn(450)) * 1e9
		qOrd := uint64(rng.Intn(60))
		g := got.UniqueSubdomains(scope, host, base, qAt, qOrd)
		w := want.UniqueSubdomains(scope, host, base, qAt, qOrd)
		if g != w {
			t.Fatalf("random %d: got %d want %d", i, g, w)
		}
	}
}

func TestUniqueSubdomainsPerformanceAfterCap(t *testing.T) {
	tr := NewHostTracker()
	const observations = 100000
	const lookups = 50000
	start := time.Now()
	for i := 0; i < observations; i++ {
		host := fmt.Sprintf("10.0.%d.%d", (i/256)%256, i%256)
		tr.Observe("s", host, fmt.Sprintf("h%d.tun.example.com", i), int64(i+1)*1e7, uint64(i+1))
	}
	observeElapsed := time.Since(start)
	start = time.Now()
	var sink uint32
	for i := 0; i < lookups; i++ {
		idx := observations - 1 - (i % 1000)
		host := fmt.Sprintf("10.0.%d.%d", (idx/256)%256, idx%256)
		sink += tr.UniqueSubdomains("s", host, "example.com", int64(observations)*1e7, uint64(observations))
	}
	lookupElapsed := time.Since(start)
	if observeElapsed > 2*time.Second {
		t.Fatalf("observe %d queries took %s, want < 2s", observations, observeElapsed)
	}
	if lookupElapsed > 2*time.Second {
		t.Fatalf("lookup %d times took %s, want < 2s", lookups, lookupElapsed)
	}
	if sink == 0 {
		t.Fatal("expected non-zero unique subdomain sink")
	}
	t.Logf("dns observe %d: %s; lookup %d: %s", observations, observeElapsed, lookups, lookupElapsed)
}
