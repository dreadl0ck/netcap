package peerhistory

import "math"

type oracleTracker struct {
	starts     []Start
	byObs      map[string]int
	limit      int
	incomplete bool
}

func newOracle(limit int) *oracleTracker {
	return &oracleTracker{byObs: map[string]int{}, limit: limit}
}

func (t *oracleTracker) ObserveStart(s Start) {
	if s.SrcIP == "" || s.DstIP == "" || s.ObsID == "" {
		return
	}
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

func (t *oracleTracker) NoteSNI(obsID, sni string) {
	if obsID == "" || sni == "" {
		return
	}
	i, ok := t.byObs[obsID]
	if !ok {
		return
	}
	if t.starts[i].SNI == "" {
		t.starts[i].SNI = sni
	}
}

func oracleVisible(at int64, ordinal uint64, s Start) bool {
	if s.At > at {
		return false
	}
	if ordinal > 0 && s.Ordinal > ordinal {
		return false
	}
	return true
}

func oracleBeforeStart(cur, other Start) bool {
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

func oracleSortInt64(v []int64) {
	for i := 1; i < len(v); i++ {
		j := i
		for j > 0 && v[j] < v[j-1] {
			v[j], v[j-1] = v[j-1], v[j]
			j--
		}
	}
}

func (t *oracleTracker) Lookup(obsID string, at int64, ordinal uint64) Snapshot {
	snap := Snapshot{BeaconIATCV: math.NaN(), SNIIATCV: math.NaN()}
	snap.Incomplete = t.incomplete
	idx, ok := t.byObs[obsID]
	if !ok {
		return snap
	}
	cur := t.starts[idx]
	if !oracleVisible(at, ordinal, cur) {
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
		if s.Scope != cur.Scope || !oracleVisible(at, ordinal, s) {
			continue
		}
		prior := oracleBeforeStart(cur, s)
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
	oracleSortInt64(beaconTimes)
	oracleSortInt64(sniTimes)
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
