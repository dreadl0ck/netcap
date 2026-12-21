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
	seq uint64
	s   Start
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
	old := t.starts[t.head].s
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
	t.starts[slot] = storedStart{seq: seq, s: s}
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
	srcUnseen, pairUnseen, serviceUnseen, sniUnseen := true, true, true, cur.SNI != ""
	var beaconTimes, sniTimes []int64
	fanout, fanin := map[string]struct{}{}, map[string]struct{}{}
	ports, protos := map[string]struct{}{}, map[string]struct{}{}
	newPeers := map[string]struct{}{}
	seenPeersBeforeWindow := map[string]struct{}{}
	windowStart := at - WindowNS
	srcDeque := t.bySrc[key2(cur.Scope, cur.SrcIP)]
	for _, seq := range t.prefixSeqs(srcDeque, at) {
		s, ok := t.startBySeq(seq)
		if !ok || s.Scope != cur.Scope || s.SrcIP != cur.SrcIP || !visible(at, ordinal, s) {
			continue
		}
		prior := beforeStart(cur, s)
		if prior {
			srcUnseen = false
		}
		if prior && s.DstIP == cur.DstIP {
			pairUnseen = false
		}
		inWin := s.At > windowStart && s.At <= at
		if !inWin {
			if s.At <= windowStart {
				seenPeersBeforeWindow[s.DstIP] = struct{}{}
			}
			continue
		}
		snap.SrcStarts300s++
		fanout[s.DstIP] = struct{}{}
		ports[s.DstPort] = struct{}{}
		if s.Proto != "" {
			protos[s.Proto] = struct{}{}
		}
		if s.DstIP == cur.DstIP {
			snap.PairStarts300s++
		}
	}
	for _, seq := range t.windowSeqs(t.byDst[key2(cur.Scope, cur.DstIP)], at) {
		s, ok := t.startBySeq(seq)
		if !ok || s.Scope != cur.Scope || s.DstIP != cur.DstIP || !visible(at, ordinal, s) {
			continue
		}
		if s.At > windowStart && s.At <= at {
			snap.DstStarts300s++
			fanin[s.SrcIP] = struct{}{}
		}
	}
	for _, seq := range t.prefixSeqs(t.byService[key5(cur.Scope, cur.SrcIP, cur.DstIP, cur.DstPort, cur.Proto)], at) {
		s, ok := t.startBySeq(seq)
		if !ok || s.Scope != cur.Scope || !visible(at, ordinal, s) {
			continue
		}
		if s.SrcIP != cur.SrcIP || s.DstIP != cur.DstIP || s.DstPort != cur.DstPort || s.Proto != cur.Proto {
			continue
		}
		if beforeStart(cur, s) {
			serviceUnseen = false
		}
		beaconTimes = append(beaconTimes, s.At)
		if s.At > windowStart && s.At <= at {
			snap.ServiceStarts300s++
		}
	}
	if cur.SNI != "" {
		for _, seq := range t.bySNI[key3(cur.Scope, cur.SrcIP, cur.SNI)].live() {
			s, ok := t.startBySeq(seq)
			if !ok || s.Scope != cur.Scope || s.SrcIP != cur.SrcIP || s.SNI != cur.SNI || !visible(at, ordinal, s) {
				continue
			}
			if beforeStart(cur, s) {
				sniUnseen = false
			}
			sniTimes = append(sniTimes, s.At)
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
	snap.SrcFanout300s = uint32(len(fanout))
	snap.DstFanin300s = uint32(len(fanin))
	snap.SrcPortDiv300s = uint32(len(ports))
	snap.SrcProtoDiv300s = uint32(len(protos))
	if snap.SrcStarts300s > 0 {
		for peer := range fanout {
			if _, seen := seenPeersBeforeWindow[peer]; !seen {
				newPeers[peer] = struct{}{}
			}
		}
		snap.SrcNewPeerRatio = float64(len(newPeers)) / float64(snap.SrcStarts300s)
	}
	return snap
}
