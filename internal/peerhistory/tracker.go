// Package peerhistory keeps causal per-host and per-service connection history.
package peerhistory

import (
	"math"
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

type Tracker struct {
	mu         sync.Mutex
	starts     []Start
	byObs      map[string]int
	limit      int
	incomplete bool
}

func New() *Tracker {
	return &Tracker{byObs: map[string]int{}, limit: MaxEvents}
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
	if len(t.starts) >= t.limit {
		dropped := t.starts[0]
		delete(t.byObs, dropped.ObsID)
		t.starts = append([]Start(nil), t.starts[1:]...)
		for i := range t.starts {
			t.byObs[t.starts[i].ObsID] = i
		}
		t.incomplete = true
	}
	t.byObs[s.ObsID] = len(t.starts)
	t.starts = append(t.starts, s)
}

func (t *Tracker) NoteSNI(obsID, sni string) {
	if t == nil || obsID == "" || sni == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	i, ok := t.byObs[obsID]
	if !ok {
		return
	}
	if t.starts[i].SNI == "" {
		t.starts[i].SNI = sni
	}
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

// Lookup returns history for obsID using only starts visible at at/ordinal.
func (t *Tracker) Lookup(obsID string, at int64, ordinal uint64) Snapshot {
	snap := Snapshot{BeaconIATCV: math.NaN(), SNIIATCV: math.NaN()}
	if t == nil {
		return snap
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	snap.Incomplete = t.incomplete
	idx, ok := t.byObs[obsID]
	if !ok {
		return snap
	}
	cur := t.starts[idx]
	if !visible(at, ordinal, cur) {
		return snap
	}
	srcUnseen, pairUnseen, serviceUnseen, sniUnseen := true, true, true, cur.SNI != ""
	var beaconTimes, sniTimes []int64
	fanout, fanin := map[string]struct{}{}, map[string]struct{}{}
	ports, protos := map[string]struct{}{}, map[string]struct{}{}
	newPeers := map[string]struct{}{}
	seenPeersBeforeWindow := map[string]struct{}{}
	windowStart := at - WindowNS
	for _, s := range t.starts {
		if s.Scope != cur.Scope || !visible(at, ordinal, s) {
			continue
		}
		prior := beforeStart(cur, s)
		if prior && s.SrcIP == cur.SrcIP {
			srcUnseen = false
		}
		if prior && s.SrcIP == cur.SrcIP && s.DstIP == cur.DstIP {
			pairUnseen = false
		}
		if prior && s.SrcIP == cur.SrcIP && s.DstIP == cur.DstIP && s.DstPort == cur.DstPort && s.Proto == cur.Proto {
			serviceUnseen = false
		}
		if cur.SNI != "" && prior && s.SrcIP == cur.SrcIP && s.SNI == cur.SNI {
			sniUnseen = false
		}
		if s.SrcIP == cur.SrcIP && s.DstIP == cur.DstIP && s.DstPort == cur.DstPort && s.Proto == cur.Proto {
			beaconTimes = append(beaconTimes, s.At)
		}
		if cur.SNI != "" && s.SrcIP == cur.SrcIP && s.SNI == cur.SNI {
			sniTimes = append(sniTimes, s.At)
		}
		inWin := s.At > windowStart && s.At <= at
		if !inWin {
			if s.SrcIP == cur.SrcIP && s.At <= windowStart {
				seenPeersBeforeWindow[s.DstIP] = struct{}{}
			}
			continue
		}
		if s.SrcIP == cur.SrcIP {
			snap.SrcStarts300s++
			fanout[s.DstIP] = struct{}{}
			ports[s.DstPort] = struct{}{}
			if s.Proto != "" {
				protos[s.Proto] = struct{}{}
			}
		}
		if s.DstIP == cur.DstIP {
			snap.DstStarts300s++
			fanin[s.SrcIP] = struct{}{}
		}
		if s.SrcIP == cur.SrcIP && s.DstIP == cur.DstIP {
			snap.PairStarts300s++
		}
		if s.SrcIP == cur.SrcIP && s.DstIP == cur.DstIP && s.DstPort == cur.DstPort && s.Proto == cur.Proto {
			snap.ServiceStarts300s++
		}
	}
	sortInt64(beaconTimes)
	sortInt64(sniTimes)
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

func sortInt64(v []int64) {
	for i := 1; i < len(v); i++ {
		j := i
		for j > 0 && v[j] < v[j-1] {
			v[j], v[j-1] = v[j-1], v[j]
			j--
		}
	}
}
