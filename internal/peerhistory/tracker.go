// Package peerhistory keeps causal per-host and per-service connection history.
package peerhistory

import (
	"math"
	"slices"
	"sort"
	"sync"
)

const (
	WindowNS  int64 = 300e9
	MaxEvents       = 65536
)

// Start is one connection observation start.
type Start struct {
	At      int64
	Ordinal uint64
	Scope   string
	SrcIP   string
	DstIP   string
	DstPort string
	Proto   string
	SNI     string
	ObsID   string
}

// Snapshot is the Connection-facing peer/service history.
type Snapshot struct {
	SrcUnseen         bool
	PairUnseen        bool
	ServiceUnseen     bool
	SNIUnseen         bool
	BeaconCount       uint32
	BeaconIATMeanNS   float64
	BeaconIATCV       float64
	SNIIATCV          float64
	SrcFanout300s     uint32
	DstFanin300s      uint32
	SrcPortDiv300s    uint32
	SrcProtoDiv300s   uint32
	SrcStarts300s     uint32
	DstStarts300s     uint32
	PairStarts300s    uint32
	ServiceStarts300s uint32
	SrcNewPeerRatio   float64
	Incomplete        bool
}

type storedStart struct {
	s Start
	// The strings of s by number.
	scope, src, dst, port, proto uint32
}

// Tracker stores bounded, ordinal-aware connection-start history.
type Tracker struct {
	mu         sync.Mutex
	starts     []storedStart
	head       int
	n          int
	nextSeq    uint64
	oldestSeq  uint64
	byObs      map[string]uint64
	limit      int
	incomplete bool
	bySrc      map[string]*seqDeque
	byDst      map[string]*seqDeque
	byService  map[string]*seqDeque
	bySNI      map[string]*seqDeque

	hosts, ports, protos, scopes names
	// Working memory of Lookup.
	peers, before, seenPorts, seenProtos marks
	fanout                               []uint32
	times                                []int64
}

func New() *Tracker {
	return newWithLimit(MaxEvents)
}

func newWithLimit(limit int) *Tracker {
	if limit < 1 {
		limit = 1
	}
	return &Tracker{
		starts:    make([]storedStart, limit),
		nextSeq:   1,
		oldestSeq: 1,
		byObs:     map[string]uint64{},
		limit:     limit,
		bySrc:     map[string]*seqDeque{},
		byDst:     map[string]*seqDeque{},
		byService: map[string]*seqDeque{},
		bySNI:     map[string]*seqDeque{},
	}
}

func dequeOf(m map[string]*seqDeque, key string) *seqDeque {
	d := m[key]
	if d == nil {
		d = &seqDeque{}
		m[key] = d
	}
	return d
}

func (t *Tracker) slot(seq uint64) int {
	i := t.head + int(seq-t.oldestSeq)
	if i >= t.limit {
		i -= t.limit
	}
	return i
}

// stored returns the start with a sequence number, or nil once it was dropped.
func (t *Tracker) stored(seq uint64) *storedStart {
	if seq < t.oldestSeq || seq >= t.nextSeq {
		return nil
	}
	return &t.starts[t.slot(seq)]
}

func (t *Tracker) startBySeq(seq uint64) (Start, bool) {
	if seq < t.oldestSeq || seq >= t.nextSeq {
		return Start{}, false
	}
	return t.starts[t.slot(seq)].s, true
}

func (t *Tracker) startByObs(obsID string) (Start, uint64, bool) {
	seq, ok := t.byObs[obsID]
	if !ok {
		return Start{}, 0, false
	}
	s, ok := t.startBySeq(seq)
	return s, seq, ok
}

func dropIndex(m map[string]*seqDeque, key string, oldest uint64) {
	d := m[key]
	if d == nil {
		return
	}
	d.dropOlderThan(oldest)
	if d.empty() {
		delete(m, key)
	}
}

func (t *Tracker) evictOldest() {
	e := t.starts[t.head]
	old := e.s
	t.scopes.release(e.scope)
	t.hosts.release(e.src)
	t.hosts.release(e.dst)
	t.ports.release(e.port)
	t.protos.release(e.proto)
	t.starts[t.head] = storedStart{}
	t.head = (t.head + 1) % t.limit
	t.n--
	t.oldestSeq++
	t.incomplete = true
	delete(t.byObs, old.ObsID)
	dropIndex(t.bySrc, key2(old.Scope, old.SrcIP), t.oldestSeq)
	dropIndex(t.byDst, key2(old.Scope, old.DstIP), t.oldestSeq)
	dropIndex(t.byService, key5(old.Scope, old.SrcIP, old.DstIP, old.DstPort, old.Proto), t.oldestSeq)
	if old.SNI != "" {
		k := key3(old.Scope, old.SrcIP, old.SNI)
		if d := t.bySNI[k]; d != nil {
			d.removeSeq(t.oldestSeq - 1)
			if d.empty() {
				delete(t.bySNI, k)
			}
		}
	}
}

func (t *Tracker) ObserveStart(s Start) {
	if t == nil || s.SrcIP == "" || s.DstIP == "" || s.ObsID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.byObs[s.ObsID]; ok {
		return
	}
	if t.n >= t.limit {
		t.evictOldest()
	}
	seq := t.nextSeq
	t.nextSeq++
	slot := (t.head + t.n) % t.limit
	t.starts[slot] = storedStart{
		s: s, scope: t.scopes.acquire(s.Scope), src: t.hosts.acquire(s.SrcIP), dst: t.hosts.acquire(s.DstIP),
		port: t.ports.acquire(s.DstPort), proto: t.protos.acquire(s.Proto),
	}
	t.n++
	t.byObs[s.ObsID] = seq
	dequeOf(t.bySrc, key2(s.Scope, s.SrcIP)).push(seq, s.At)
	dequeOf(t.byDst, key2(s.Scope, s.DstIP)).push(seq, s.At)
	dequeOf(t.byService, key5(s.Scope, s.SrcIP, s.DstIP, s.DstPort, s.Proto)).push(seq, s.At)
	if s.SNI != "" {
		dequeOf(t.bySNI, key3(s.Scope, s.SrcIP, s.SNI)).push(seq, s.At)
	}
}

func (t *Tracker) NoteSNI(obsID, sni string) {
	if t == nil || obsID == "" || sni == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s, seq, ok := t.startByObs(obsID)
	if !ok || s.SNI != "" {
		return
	}
	t.starts[t.slot(seq)].s.SNI = sni
	dequeOf(t.bySNI, key3(s.Scope, s.SrcIP, sni)).push(seq, s.At)
}

func visible(at int64, ordinal uint64, s *Start) bool {
	if s.At > at {
		return false
	}
	if ordinal > 0 && s.Ordinal > ordinal {
		return false
	}
	return true
}

func beforeStart(cur, other *Start) bool {
	if other.At < cur.At {
		return true
	}
	if other.At > cur.At {
		return false
	}
	if cur.Ordinal > 0 && other.Ordinal > 0 {
		return other.Ordinal < cur.Ordinal
	}
	return other.ObsID < cur.ObsID
}

func iatStats(times []int64) (mean, cv float64) {
	if len(times) < 2 {
		return 0, math.NaN()
	}
	n := len(times) - 1
	gap := func(i int) float64 { return max(0, float64(times[i]-times[i-1])) }
	var sum float64
	for i := 1; i <= n; i++ {
		sum += gap(i)
	}
	mean = sum / float64(n)
	if n < 2 || mean == 0 {
		return mean, math.NaN()
	}
	var ss float64
	for i := 1; i <= n; i++ {
		d := gap(i) - mean
		ss += d * d
	}
	std := math.Sqrt(ss / float64(n-1))
	return mean, std / mean
}

func (t *Tracker) startTime(seq uint64) (int64, bool) {
	if e := t.stored(seq); e != nil {
		return e.s.At, true
	}
	return 0, false
}

func (t *Tracker) windowSeqs(d *seqDeque, at int64) []uint64 {
	seqs := d.live()
	if len(seqs) == 0 || d == nil || !d.sorted {
		return seqs
	}
	windowStart := at - WindowNS
	lo := sort.Search(len(seqs), func(i int) bool {
		ts, ok := t.startTime(seqs[i])
		return ok && ts > windowStart
	})
	hi := sort.Search(len(seqs), func(i int) bool {
		ts, ok := t.startTime(seqs[i])
		return ok && ts > at
	})
	if lo > hi {
		return nil
	}
	return seqs[lo:hi]
}

func (t *Tracker) prefixSeqs(d *seqDeque, at int64) []uint64 {
	seqs := d.live()
	if len(seqs) == 0 || d == nil || !d.sorted {
		return seqs
	}
	hi := sort.Search(len(seqs), func(i int) bool {
		ts, ok := t.startTime(seqs[i])
		return ok && ts > at
	})
	return seqs[:hi]
}

// Lookup returns history for obsID using only starts visible at at/ordinal.
func (t *Tracker) Lookup(obsID string, at int64, ordinal uint64) Snapshot {
	snap := Snapshot{BeaconIATCV: math.NaN(), SNIIATCV: math.NaN()}
	if t == nil {
		return snap
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	snap.Incomplete = t.incomplete
	seq, ok := t.byObs[obsID]
	me := t.stored(seq)
	if !ok || me == nil || !visible(at, ordinal, &me.s) {
		return snap
	}
	cur := &me.s
	windowStart := at - WindowNS
	// each visits the visible starts among seqs.
	each := func(seqs []uint64, visit func(*storedStart)) {
		for _, seq := range seqs {
			if e := t.stored(seq); e != nil && e.scope == me.scope && visible(at, ordinal, &e.s) {
				visit(e)
			}
		}
	}
	inWindow := func(e *storedStart) bool { return e.s.At > windowStart }

	snap.SrcUnseen, snap.PairUnseen, snap.ServiceUnseen, snap.SNIUnseen = true, true, true, cur.SNI != ""
	t.peers.reset(len(t.hosts.keys))
	t.before.reset(len(t.hosts.keys))
	t.seenPorts.reset(len(t.ports.keys))
	t.seenProtos.reset(len(t.protos.keys))
	t.fanout = t.fanout[:0]
	each(t.prefixSeqs(t.bySrc[key2(cur.Scope, cur.SrcIP)], at), func(e *storedStart) {
		if e.src != me.src {
			return
		}
		pair := e.dst == me.dst
		if (snap.SrcUnseen || pair && snap.PairUnseen) && beforeStart(cur, &e.s) {
			snap.SrcUnseen = false
			snap.PairUnseen = snap.PairUnseen && !pair
		}
		if !inWindow(e) {
			t.before.add(e.dst)
			return
		}
		snap.SrcStarts300s++
		if pair {
			snap.PairStarts300s++
		}
		if t.peers.add(e.dst) {
			t.fanout = append(t.fanout, e.dst)
		}
		t.seenPorts.add(e.port)
		if e.s.Proto != "" {
			t.seenProtos.add(e.proto)
		}
	})
	snap.SrcFanout300s, snap.SrcPortDiv300s, snap.SrcProtoDiv300s = t.peers.n, t.seenPorts.n, t.seenProtos.n
	if snap.SrcStarts300s > 0 {
		fresh := 0
		for _, peer := range t.fanout {
			if !t.before.has(peer) {
				fresh++
			}
		}
		snap.SrcNewPeerRatio = float64(fresh) / float64(snap.SrcStarts300s)
	}

	t.peers.reset(len(t.hosts.keys))
	each(t.windowSeqs(t.byDst[key2(cur.Scope, cur.DstIP)], at), func(e *storedStart) {
		if e.dst == me.dst && inWindow(e) {
			snap.DstStarts300s++
			t.peers.add(e.src)
		}
	})
	snap.DstFanin300s = t.peers.n

	t.times = t.times[:0]
	each(t.prefixSeqs(t.byService[key5(cur.Scope, cur.SrcIP, cur.DstIP, cur.DstPort, cur.Proto)], at), func(e *storedStart) {
		if e.src != me.src || e.dst != me.dst || e.port != me.port || e.proto != me.proto {
			return
		}
		snap.ServiceUnseen = snap.ServiceUnseen && !beforeStart(cur, &e.s)
		t.times = append(t.times, e.s.At)
		if inWindow(e) {
			snap.ServiceStarts300s++
		}
	})
	slices.Sort(t.times)
	snap.BeaconCount = uint32(len(t.times))
	snap.BeaconIATMeanNS, snap.BeaconIATCV = iatStats(t.times)

	if cur.SNI != "" {
		t.times = t.times[:0]
		each(t.bySNI[key3(cur.Scope, cur.SrcIP, cur.SNI)].live(), func(e *storedStart) {
			if e.src != me.src || e.s.SNI != cur.SNI {
				return
			}
			snap.SNIUnseen = snap.SNIUnseen && !beforeStart(cur, &e.s)
			t.times = append(t.times, e.s.At)
		})
		slices.Sort(t.times)
		_, snap.SNIIATCV = iatStats(t.times)
	}
	return snap
}
