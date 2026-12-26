package dnsquery

import (
	"sort"
	"sync"
)

type hostEvent struct {
	at        int64
	ordinal   uint64
	scope     string
	host      string
	base      string
	subdomain string
}

type storedHostEvent struct {
	seq uint64
	ev  hostEvent
}

// HostTracker counts causal unique subdomains per source host and base domain.
type HostTracker struct {
	mu         sync.Mutex
	events     []storedHostEvent
	head       int
	n          int
	nextSeq    uint64
	oldestSeq  uint64
	limit      int
	incomplete bool
	byHostBase map[string]*seqDeque

	// lookups by the ordinal of the packet they were made for, and the oldest
	// ordinals first.
	lookups map[uint64]hostLookup
	asked   []uint64
}

// hostLookup is a call of UniqueSubdomains and, once settled, its result.
type hostLookup struct {
	scope, host, base string
	at                int64
	n                 uint32
	settled           bool
}

func NewHostTracker() *HostTracker {
	return newHostTrackerWithLimit(MaxEvents)
}

func newHostTrackerWithLimit(limit int) *HostTracker {
	if limit < 1 {
		limit = 1
	}
	return &HostTracker{
		events:     make([]storedHostEvent, limit),
		nextSeq:    1,
		oldestSeq:  1,
		limit:      limit,
		byHostBase: map[string]*seqDeque{},
		lookups:    map[uint64]hostLookup{},
	}
}

func (t *HostTracker) eventBySeq(seq uint64) (hostEvent, bool) {
	if seq < t.oldestSeq || seq >= t.nextSeq {
		return hostEvent{}, false
	}
	slot := (t.head + int(seq-t.oldestSeq)) % t.limit
	return t.events[slot].ev, true
}

func (t *HostTracker) evictOldest() {
	old := t.events[t.head].ev
	t.events[t.head] = storedHostEvent{}
	t.head = (t.head + 1) % t.limit
	t.n--
	t.oldestSeq++
	t.incomplete = true
	k := hostKey(old.scope, old.host, old.base)
	if d := t.byHostBase[k]; d != nil {
		d.dropOlderThan(t.oldestSeq)
		if d.empty() {
			delete(t.byHostBase, k)
		}
	}
}

func (t *HostTracker) Observe(scope, host, name string, at int64, ordinal uint64) {
	if t == nil || host == "" {
		return
	}
	lex := AnalyzeName(name)
	if lex.Subdomain == "" || lex.BaseDomain == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n >= t.limit {
		t.evictOldest()
	}
	seq := t.nextSeq
	t.nextSeq++
	slot := (t.head + t.n) % t.limit
	ev := hostEvent{at: at, ordinal: ordinal, scope: scope, host: host, base: lex.BaseDomain, subdomain: lex.Subdomain}
	t.events[slot] = storedHostEvent{seq: seq, ev: ev}
	t.n++
	d := t.byHostBase[hostKey(scope, host, lex.BaseDomain)]
	if d == nil {
		d = &seqDeque{}
		t.byHostBase[hostKey(scope, host, lex.BaseDomain)] = d
	}
	d.push(seq, at)
}

func (t *HostTracker) eventTime(seq uint64) (int64, bool) {
	ev, ok := t.eventBySeq(seq)
	return ev.at, ok
}

func (t *HostTracker) windowSeqs(d *seqDeque, at int64) []uint64 {
	seqs := d.live()
	if len(seqs) == 0 || d == nil || !d.sorted {
		return seqs
	}
	windowStart := at - WindowNS
	lo := sort.Search(len(seqs), func(i int) bool {
		ts, ok := t.eventTime(seqs[i])
		return ok && ts > windowStart
	})
	hi := sort.Search(len(seqs), func(i int) bool {
		ts, ok := t.eventTime(seqs[i])
		return ok && ts > at
	})
	if lo > hi {
		return nil
	}
	return seqs[lo:hi]
}

// UniqueSubdomains counts what the queries observed so far show. Workers handle
// packets concurrently, so earlier queries may still be missing; Settle repeats
// the lookup when they no longer can be.
func (t *HostTracker) UniqueSubdomains(scope, host, base string, at int64, ordinal uint64) uint32 {
	if t == nil || host == "" || base == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, known := t.lookups[ordinal]; !known && ordinal > 0 {
		if len(t.asked) >= t.limit {
			delete(t.lookups, t.asked[0])
			t.asked = t.asked[1:]
		}
		t.asked = append(t.asked, ordinal)
	}
	if ordinal > 0 {
		t.lookups[ordinal] = hostLookup{scope: scope, host: host, base: base, at: at}
	}
	return t.unique(scope, host, base, at, ordinal)
}

// Settle returns the result of the lookup made for the packet with this
// ordinal. Call it once every worker is past that packet. It fails if the
// lookup is unknown or queries that might count were dropped since.
func (t *HostTracker) Settle(ordinal uint64) (uint32, bool) {
	if t == nil {
		return 0, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	q, ok := t.lookups[ordinal]
	if !ok {
		return 0, false
	}
	if !q.settled {
		if t.incomplete && t.events[t.head].ev.at > q.at-WindowNS {
			return 0, false
		}
		q.n, q.settled = t.unique(q.scope, q.host, q.base, q.at, ordinal), true
		t.lookups[ordinal] = q
	}
	return q.n, true
}

func (t *HostTracker) unique(scope, host, base string, at int64, ordinal uint64) uint32 {
	seen := map[string]struct{}{}
	windowStart := at - WindowNS
	d := t.byHostBase[hostKey(scope, host, base)]
	for _, seq := range t.windowSeqs(d, at) {
		ev, ok := t.eventBySeq(seq)
		if !ok || ev.scope != scope || ev.host != host || ev.base != base {
			continue
		}
		if ev.at > at || ev.at <= windowStart {
			continue
		}
		if ordinal > 0 && ev.ordinal > ordinal {
			continue
		}
		seen[ev.subdomain] = struct{}{}
	}
	return uint32(len(seen))
}
