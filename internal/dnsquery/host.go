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

func (t *HostTracker) UniqueSubdomains(scope, host, base string, at int64, ordinal uint64) uint32 {
	if t == nil || host == "" || base == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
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
