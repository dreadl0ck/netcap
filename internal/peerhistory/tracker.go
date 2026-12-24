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
	seq     uint64
	s       Start
	scopeID uint32
	srcID   uint32
	dstID   uint32
	portID  uint32
	protoID uint32
	sniID   uint32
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
	intern     internTable
	bySrc      map[pairKey]*seqDeque
	byDst      map[pairKey]*seqDeque
	byPair     map[tripleKey]*seqDeque
	byService  map[quintKey]*seqDeque
	bySNI      map[tripleKey]*seqDeque
	fanout     map[uint32]struct{}
	fanin      map[uint32]struct{}
	ports      map[uint32]struct{}
	protos     map[uint32]struct{}
	newPeers   map[uint32]struct{}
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
		intern:    newInternTable(),
		bySrc:     map[pairKey]*seqDeque{},
		byDst:     map[pairKey]*seqDeque{},
		byPair:    map[tripleKey]*seqDeque{},
		byService: map[quintKey]*seqDeque{},
		bySNI:     map[tripleKey]*seqDeque{},
		fanout:    map[uint32]struct{}{},
		fanin:     map[uint32]struct{}{},
		ports:     map[uint32]struct{}{},
		protos:    map[uint32]struct{}{},
		newPeers:  map[uint32]struct{}{},
	}
}

func dequeOf[K comparable](m map[K]*seqDeque, key K) *seqDeque {
	d := m[key]
	if d == nil {
		d = &seqDeque{}
		m[key] = d
	}
	return d
}

func (t *Tracker) slot(seq uint64) int {
	return (t.head + int(seq-t.oldestSeq)) % t.limit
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

func dropIndex[K comparable](m map[K]*seqDeque, key K, oldest uint64) {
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
	old := t.starts[t.head]
	t.starts[t.head] = storedStart{}
	t.head = (t.head + 1) % t.limit
	t.n--
	t.oldestSeq++
	t.incomplete = true
	delete(t.byObs, old.s.ObsID)
	dropIndex(t.bySrc, pairKey{old.scopeID, old.srcID}, t.oldestSeq)
	dropIndex(t.byDst, pairKey{old.scopeID, old.dstID}, t.oldestSeq)
	pair := tripleKey{old.scopeID, old.srcID, old.dstID}
	dropIndex(t.byPair, pair, t.oldestSeq)
	dropIndex(t.byService, quintKey{old.scopeID, old.srcID, old.dstID, old.portID, old.protoID}, t.oldestSeq)
	if old.s.SNI != "" {
		k := tripleKey{old.scopeID, old.srcID, old.sniID}
		if d := t.bySNI[k]; d != nil {
			d.removeSeq(t.oldestSeq - 1)
			if d.empty() {
				delete(t.bySNI, k)
			}
		}
	}
}

func (t *Tracker) startStored(seq uint64) (storedStart, bool) {
	if seq < t.oldestSeq || seq >= t.nextSeq {
		return storedStart{}, false
	}
	return t.starts[t.slot(seq)], true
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
	stored := storedStart{
		seq: seq, s: s,
		scopeID: t.intern.id(s.Scope), srcID: t.intern.id(s.SrcIP), dstID: t.intern.id(s.DstIP),
		portID: t.intern.id(s.DstPort), protoID: t.intern.id(s.Proto), sniID: t.intern.id(s.SNI),
	}
	t.starts[slot] = stored
	t.n++
	t.byObs[s.ObsID] = seq
	dequeOf(t.bySrc, pairKey{stored.scopeID, stored.srcID}).push(seq, s.At)
	dequeOf(t.byDst, pairKey{stored.scopeID, stored.dstID}).push(seq, s.At)
	pair := tripleKey{stored.scopeID, stored.srcID, stored.dstID}
	dequeOf(t.byPair, pair).push(seq, s.At)
	dequeOf(t.byService, quintKey{stored.scopeID, stored.srcID, stored.dstID, stored.portID, stored.protoID}).push(seq, s.At)
	if s.SNI != "" {
		dequeOf(t.bySNI, tripleKey{stored.scopeID, stored.srcID, stored.sniID}).push(seq, s.At)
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
	slot := t.slot(seq)
	t.starts[slot].s.SNI = sni
	t.starts[slot].sniID = t.intern.id(sni)
	dequeOf(t.bySNI, tripleKey{t.starts[slot].scopeID, t.starts[slot].srcID, t.starts[slot].sniID}).push(seq, s.At)
}

func visible(at int64, ordinal uint64, s Start) bool {
	if s.At > at {
		return false
	}
	if ordinal > 0 && s.Ordinal > ordinal {
		return false
	}
	return true
}

func beforeStart(cur, other Start) bool {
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
	var sum float64
	iats := make([]float64, n)
	for i := 1; i < len(times); i++ {
		d := float64(times[i] - times[i-1])
		if d < 0 {
			d = 0
		}
		iats[i-1] = d
		sum += d
	}
	mean = sum / float64(n)
	if n < 2 || mean == 0 {
		return mean, math.NaN()
	}
	var ss float64
	for _, v := range iats {
		d := v - mean
		ss += d * d
	}
	std := math.Sqrt(ss / float64(n-1))
	return mean, std / mean
}

func (t *Tracker) startTime(seq uint64) (int64, bool) {
	s, ok := t.startBySeq(seq)
	return s.At, ok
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
	cur, _, ok := t.startByObs(obsID)
	if !ok || !visible(at, ordinal, cur) {
		return snap
	}
	curStored, ok := t.startStoredByObs(obsID)
	if !ok {
		return snap
	}
	srcUnseen, pairUnseen, serviceUnseen, sniUnseen := true, true, true, cur.SNI != ""
	var beaconTimes, sniTimes []int64
	clear(t.fanout)
	clear(t.fanin)
	clear(t.ports)
	clear(t.protos)
	clear(t.newPeers)
	windowStart := at - WindowNS
	srcDeque := t.bySrc[pairKey{curStored.scopeID, curStored.srcID}]
	for _, seq := range t.prefixSeqs(srcDeque, at) {
		st, ok := t.startStored(seq)
		if !ok || st.scopeID != curStored.scopeID || st.srcID != curStored.srcID || !visible(at, ordinal, st.s) {
			continue
		}
		if beforeStart(cur, st.s) {
			srcUnseen = false
			break
		}
	}
	for _, seq := range t.windowSeqs(srcDeque, at) {
		st, ok := t.startStored(seq)
		if !ok || st.scopeID != curStored.scopeID || st.srcID != curStored.srcID || !visible(at, ordinal, st.s) {
			continue
		}
		if !(st.s.At > windowStart && st.s.At <= at) {
			continue
		}
		snap.SrcStarts300s++
		t.fanout[st.dstID] = struct{}{}
		t.ports[st.portID] = struct{}{}
		if st.s.Proto != "" {
			t.protos[st.protoID] = struct{}{}
		}
		if st.dstID == curStored.dstID {
			snap.PairStarts300s++
		}
	}
	for _, seq := range t.prefixSeqs(t.byPair[tripleKey{curStored.scopeID, curStored.srcID, curStored.dstID}], at) {
		st, ok := t.startStored(seq)
		if !ok || !visible(at, ordinal, st.s) {
			continue
		}
		if beforeStart(cur, st.s) {
			pairUnseen = false
			break
		}
	}
	for _, seq := range t.windowSeqs(t.byDst[pairKey{curStored.scopeID, curStored.dstID}], at) {
		st, ok := t.startStored(seq)
		if !ok || st.scopeID != curStored.scopeID || st.dstID != curStored.dstID || !visible(at, ordinal, st.s) {
			continue
		}
		if st.s.At > windowStart && st.s.At <= at {
			snap.DstStarts300s++
			t.fanin[st.srcID] = struct{}{}
		}
	}
	for _, seq := range t.prefixSeqs(t.byService[quintKey{curStored.scopeID, curStored.srcID, curStored.dstID, curStored.portID, curStored.protoID}], at) {
		st, ok := t.startStored(seq)
		if !ok || st.scopeID != curStored.scopeID || !visible(at, ordinal, st.s) {
			continue
		}
		if st.srcID != curStored.srcID || st.dstID != curStored.dstID || st.portID != curStored.portID || st.protoID != curStored.protoID {
			continue
		}
		if beforeStart(cur, st.s) {
			serviceUnseen = false
		}
		beaconTimes = append(beaconTimes, st.s.At)
		if st.s.At > windowStart && st.s.At <= at {
			snap.ServiceStarts300s++
		}
	}
	if cur.SNI != "" {
		for _, seq := range t.bySNI[tripleKey{curStored.scopeID, curStored.srcID, curStored.sniID}].live() {
			st, ok := t.startStored(seq)
			if !ok || st.scopeID != curStored.scopeID || st.srcID != curStored.srcID || st.sniID != curStored.sniID || !visible(at, ordinal, st.s) {
				continue
			}
			if beforeStart(cur, st.s) {
				sniUnseen = false
			}
			sniTimes = append(sniTimes, st.s.At)
		}
	}
	slices.Sort(beaconTimes)
	slices.Sort(sniTimes)
	snap.SrcUnseen = srcUnseen
	snap.PairUnseen = pairUnseen
	snap.ServiceUnseen = serviceUnseen
	snap.SNIUnseen = sniUnseen
	snap.BeaconCount = uint32(len(beaconTimes))
	snap.BeaconIATMeanNS, snap.BeaconIATCV = iatStats(beaconTimes)
	_, snap.SNIIATCV = iatStats(sniTimes)
	snap.SrcFanout300s = uint32(len(t.fanout))
	snap.DstFanin300s = uint32(len(t.fanin))
	snap.SrcPortDiv300s = uint32(len(t.ports))
	snap.SrcProtoDiv300s = uint32(len(t.protos))
	if snap.SrcStarts300s > 0 {
		for peer := range t.fanout {
			if !t.peerSeenBeforeWindow(curStored.scopeID, curStored.srcID, peer, windowStart, at, ordinal) {
				t.newPeers[peer] = struct{}{}
			}
		}
		snap.SrcNewPeerRatio = float64(len(t.newPeers)) / float64(snap.SrcStarts300s)
	}
	return snap
}

func (t *Tracker) startStoredByObs(obsID string) (storedStart, bool) {
	seq, ok := t.byObs[obsID]
	if !ok {
		return storedStart{}, false
	}
	return t.startStored(seq)
}

func (t *Tracker) peerSeenBeforeWindow(scopeID, srcID, dstID uint32, windowStart, at int64, ordinal uint64) bool {
	for _, seq := range t.byPair[tripleKey{scopeID, srcID, dstID}].live() {
		st, ok := t.startStored(seq)
		if !ok || !visible(at, ordinal, st.s) {
			continue
		}
		if st.s.At <= windowStart {
			return true
		}
	}
	return false
}
