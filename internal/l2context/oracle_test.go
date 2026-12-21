package l2context

import (
	"net"
	"strings"
)

// oracleTracker is the original flat-slice implementation, kept as a causal
// reference for equivalence tests.
type oracleTracker struct {
	events     []Observation
	binds      []oracleBind
	limit      int
	bindLimit  int
	incomplete bool
}

type oracleBind struct {
	at      int64
	ordinal uint64
	scope   string
	ip      string
	mac     string
}

func newOracle(limit, bindLimit int) *oracleTracker {
	return &oracleTracker{limit: limit, bindLimit: bindLimit}
}

func oracleCanonMAC(mac string) string {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" {
		return ""
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return mac
	}
	return hw.String()
}

func (t *oracleTracker) Observe(obs Observation) {
	obs.SrcMAC = oracleCanonMAC(obs.SrcMAC)
	obs.DstMAC = oracleCanonMAC(obs.DstMAC)
	obs.ARPSHA = oracleCanonMAC(obs.ARPSHA)
	if len(t.events) >= t.limit {
		t.events = append([]Observation(nil), t.events[1:]...)
		t.incomplete = true
	}
	t.events = append(t.events, obs)
	if obs.ARPOp != 0 && obs.ARPSPA != "" && obs.ARPSPA != "0.0.0.0" && obs.ARPSHA != "" {
		if len(t.binds) >= t.bindLimit {
			t.binds = append([]oracleBind(nil), t.binds[1:]...)
			t.incomplete = true
		}
		t.binds = append(t.binds, oracleBind{at: obs.At, ordinal: obs.Ordinal, scope: obs.Scope, ip: obs.ARPSPA, mac: obs.ARPSHA})
	}
}

func oracleVisible(at int64, ordinal uint64, eventAt int64, eventOrdinal uint64) bool {
	if eventAt > at {
		return false
	}
	if ordinal > 0 && eventOrdinal > ordinal {
		return false
	}
	return true
}

func oracleInWindow(at, eventAt int64) bool {
	return eventAt > at-WindowNS && eventAt <= at
}

func oracleNamesIP(obs Observation, ip string) bool {
	if ip == "" {
		return false
	}
	return obs.SrcIP == ip || obs.DstIP == ip || obs.ARPSPA == ip
}

func (t *oracleTracker) Lookup(scope, srcIP, dstIP, srcMAC, dstMAC string, at int64, ordinal uint64) Snapshot {
	srcMAC, dstMAC = oracleCanonMAC(srcMAC), oracleCanonMAC(dstMAC)
	var snap Snapshot
	snap.Incomplete = t.incomplete
	var firstAt, lastAt int64
	var broadcasts uint32
	for _, obs := range t.events {
		if obs.Scope != scope || !oracleVisible(at, ordinal, obs.At, obs.Ordinal) || !oracleInWindow(at, obs.At) {
			continue
		}
		if firstAt == 0 || obs.At < firstAt {
			firstAt = obs.At
		}
		if obs.At > lastAt {
			lastAt = obs.At
		}
		if obs.Broadcast {
			broadcasts++
		}
		if obs.ARPOp == 2 {
			snap.ARPReply300s++
			if obs.Gratuitous {
				snap.UnsolicitedARP300s++
			}
		} else if obs.Gratuitous {
			snap.UnsolicitedARP300s++
		}
		if obs.ARPOp != 0 && oracleNamesIP(obs, srcIP) {
			snap.SrcARP300s++
			if obs.Gratuitous && obs.ARPSPA == srcIP {
				snap.SrcGratuitousARP300s++
			}
		}
		if obs.ARPOp != 0 && oracleNamesIP(obs, dstIP) {
			snap.DstARP300s++
			if obs.Gratuitous && obs.ARPSPA == dstIP {
				snap.DstGratuitousARP300s++
			}
		}
	}
	snap.Broadcast300s = broadcasts
	if lastAt > firstAt {
		snap.BroadcastRate = float64(broadcasts) / (float64(lastAt-firstAt) / 1e9)
	} else if broadcasts > 0 {
		snap.BroadcastRate = float64(broadcasts)
	}
	snap.SrcMACsPerIP, snap.SrcMACChurn300s, snap.SrcMACMismatch = t.ipMAC(scope, srcIP, srcMAC, at, ordinal)
	snap.DstMACsPerIP, snap.DstMACChurn300s, _ = t.ipMAC(scope, dstIP, dstMAC, at, ordinal)
	snap.SrcIPsPerMAC = t.macIP(scope, srcMAC, at, ordinal)
	snap.DstIPsPerMAC = t.macIP(scope, dstMAC, at, ordinal)
	return snap
}

func (t *oracleTracker) ipMAC(scope, ip, connMAC string, at int64, ordinal uint64) (macs, churn uint32, mismatch bool) {
	if ip == "" {
		return 0, 0, false
	}
	seen := map[string]struct{}{}
	last := ""
	for _, b := range t.binds {
		if b.scope != scope || b.ip != ip || !oracleVisible(at, ordinal, b.at, b.ordinal) {
			continue
		}
		seen[b.mac] = struct{}{}
		if last != "" && last != b.mac && oracleInWindow(at, b.at) {
			churn++
		}
		last = b.mac
	}
	if connMAC != "" && last != "" && connMAC != last {
		mismatch = true
	}
	return uint32(len(seen)), churn, mismatch
}

func (t *oracleTracker) macIP(scope, mac string, at int64, ordinal uint64) uint32 {
	if mac == "" {
		return 0
	}
	seen := map[string]struct{}{}
	for _, b := range t.binds {
		if b.scope != scope || b.mac != mac || !oracleVisible(at, ordinal, b.at, b.ordinal) {
			continue
		}
		seen[b.ip] = struct{}{}
	}
	return uint32(len(seen))
}
