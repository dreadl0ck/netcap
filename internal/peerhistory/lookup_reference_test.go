package peerhistory

import (
	"math"
	"slices"
)

// lookupReference is the pre-optimization Lookup used as a bit-for-bit oracle
// for the dense-flow, out-of-order, and wraparound parity tests.
func (t *Tracker) lookupReference(obsID string, at int64, ordinal uint64) Snapshot {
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
	fanout := map[uint32]struct{}{}
	fanin := map[uint32]struct{}{}
	ports := map[uint32]struct{}{}
	protos := map[uint32]struct{}{}
	newPeers := map[uint32]struct{}{}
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
		fanout[st.dstID] = struct{}{}
		ports[st.portID] = struct{}{}
		if st.s.Proto != "" {
			protos[st.protoID] = struct{}{}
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
			fanin[st.srcID] = struct{}{}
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
	snap.SrcFanout300s = uint32(len(fanout))
	snap.DstFanin300s = uint32(len(fanin))
	snap.SrcPortDiv300s = uint32(len(ports))
	snap.SrcProtoDiv300s = uint32(len(protos))
	if snap.SrcStarts300s > 0 {
		for peer := range fanout {
			if !referencePeerSeenBeforeWindow(t, curStored.scopeID, curStored.srcID, peer, windowStart, at, ordinal) {
				newPeers[peer] = struct{}{}
			}
		}
		snap.SrcNewPeerRatio = float64(len(newPeers)) / float64(snap.SrcStarts300s)
	}
	return snap
}

func referencePeerSeenBeforeWindow(t *Tracker, scopeID, srcID, dstID uint32, windowStart, at int64, ordinal uint64) bool {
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
