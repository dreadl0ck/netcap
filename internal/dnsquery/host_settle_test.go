package dnsquery

import (
	"fmt"
	"testing"
)

func TestSettleCountsQueriesOfSlowerWorkers(t *testing.T) {
	const sec = int64(1e9)
	tr := NewHostTracker()
	ask := func(n int) { tr.Observe("s", "10.0.0.1", fmt.Sprintf("h%d.example.com", n), int64(n)*sec, uint64(n)) }
	if _, ok := tr.Settle(5); ok {
		t.Fatal("settled a lookup nobody made")
	}
	// The worker with packet 5 is ahead of those with packets 2 to 4.
	ask(1)
	ask(5)
	if n := tr.UniqueSubdomains("s", "10.0.0.1", "example.com", 5*sec, 5); n != 2 {
		t.Fatalf("first count %d", n)
	}
	for _, n := range []int{3, 2, 4, 6, 7} {
		ask(n)
	}
	for range 2 {
		// Later queries never count, not even on a second call.
		if n, ok := tr.Settle(5); !ok || n != 5 {
			t.Fatalf("settled at %d %v, want 5", n, ok)
		}
		ask(8)
	}
}

func TestSettleKeepsTheFirstCountOnceQueriesAreDropped(t *testing.T) {
	const sec = int64(1e9)
	tr := newHostTrackerWithLimit(4)
	for n := 1; n <= 3; n++ {
		tr.Observe("s", "10.0.0.1", fmt.Sprintf("h%d.example.com", n), int64(n)*sec, uint64(n))
	}
	tr.UniqueSubdomains("s", "10.0.0.1", "example.com", 3*sec, 3)
	for n := 4; n <= 6; n++ {
		tr.Observe("s", "10.0.0.1", fmt.Sprintf("h%d.example.com", n), int64(n)*sec, uint64(n))
	}
	if n, ok := tr.Settle(3); ok {
		t.Fatalf("settled at %d without the dropped queries", n)
	}
	// Lookups are bounded like the queries.
	for n := uint64(10); n < 20; n++ {
		tr.UniqueSubdomains("s", "10.0.0.1", "example.com", 3*sec, n)
	}
	if len(tr.lookups) != 4 || len(tr.asked) != 4 {
		t.Fatalf("%d lookups, %d ordinals kept", len(tr.lookups), len(tr.asked))
	}
}
