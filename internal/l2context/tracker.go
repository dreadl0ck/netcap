// Package l2context keeps causal L2/ARP host and window state for Connection snapshots.
package l2context

import (
	"net"
	"strings"
	"sync"
)

const (
	WindowNS    int64 = 300e9
	MaxEvents         = 65536
	MaxBindings       = 65536
)

// Observation is one admitted Ethernet/ARP frame.
type Observation struct {
	At         int64
	Ordinal    uint64
	Scope      string
	SrcMAC     string
	DstMAC     string
	SrcIP      string
	DstIP      string
	Broadcast  bool
	ARPOp      uint16
	Gratuitous bool
	ARPSPA     string
	ARPSHA     string
}

// Snapshot is the Connection-facing L2 summary at a causal clock.
type Snapshot struct {
	SrcARP300s           uint32
	DstARP300s           uint32
	SrcGratuitousARP300s uint32
	DstGratuitousARP300s uint32
	SrcMACsPerIP         uint32
	DstMACsPerIP         uint32
	SrcIPsPerMAC         uint32
	DstIPsPerMAC         uint32
	SrcMACChurn300s      uint32
	DstMACChurn300s      uint32
	Broadcast300s        uint32
	BroadcastRate        float64
	ARPReply300s         uint32
	UnsolicitedARP300s   uint32
	SrcMACMismatch       bool
	Incomplete           bool
}

type bindEvent struct {
	at      int64
	ordinal uint64
	scope   string
	ip      string
	mac     string
}

// Tracker stores bounded, ordinal-aware L2 evidence.
type Tracker struct {
	mu         sync.Mutex
	events     []Observation
	binds      []bindEvent
	limit      int
	bindLimit  int
	incomplete bool
	now        int64
}

func New() *Tracker {
	return &Tracker{limit: MaxEvents, bindLimit: MaxBindings}
}

func canonMAC(mac string) string {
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

func (t *Tracker) Observe(obs Observation) {
	if t == nil {
		return
	}
	obs.SrcMAC = canonMAC(obs.SrcMAC)
	obs.DstMAC = canonMAC(obs.DstMAC)
	obs.ARPSHA = canonMAC(obs.ARPSHA)
	t.mu.Lock()
	defer t.mu.Unlock()
	if obs.At >= t.now {
		t.now = obs.At
	}
	if len(t.events) >= t.limit {
		t.events = append([]Observation(nil), t.events[1:]...)
		t.incomplete = true
	}
	t.events = append(t.events, obs)
	if obs.ARPOp != 0 && obs.ARPSPA != "" && obs.ARPSPA != "0.0.0.0" && obs.ARPSHA != "" {
		if len(t.binds) >= t.bindLimit {
			t.binds = append([]bindEvent(nil), t.binds[1:]...)
			t.incomplete = true
		}
		t.binds = append(t.binds, bindEvent{at: obs.At, ordinal: obs.Ordinal, scope: obs.Scope, ip: obs.ARPSPA, mac: obs.ARPSHA})
	}
}

func visible(at int64, ordinal uint64, eventAt int64, eventOrdinal uint64) bool {
	if eventAt > at {
		return false
	}
	if ordinal > 0 && eventOrdinal > ordinal {
		return false
	}
	return true
}

func inWindow(at, eventAt int64) bool {
	return eventAt > at-WindowNS && eventAt <= at
}

func namesIP(obs Observation, ip string) bool {
	if ip == "" {
		return false
	}
	return obs.SrcIP == ip || obs.DstIP == ip || obs.ARPSPA == ip
}

// Lookup returns L2 signals for the flow endpoints at or before at/ordinal.
func (t *Tracker) Lookup(scope, srcIP, dstIP, srcMAC, dstMAC string, at int64, ordinal uint64) Snapshot {
	if t == nil {
		return Snapshot{}
	}
	srcMAC, dstMAC = canonMAC(srcMAC), canonMAC(dstMAC)
	t.mu.Lock()
	defer t.mu.Unlock()
	var snap Snapshot
	snap.Incomplete = t.incomplete
	var firstAt, lastAt int64
	var broadcasts uint32
	for _, obs := range t.events {
		if obs.Scope != scope || !visible(at, ordinal, obs.At, obs.Ordinal) || !inWindow(at, obs.At) {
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
		if obs.ARPOp != 0 && namesIP(obs, srcIP) {
			snap.SrcARP300s++
			if obs.Gratuitous && obs.ARPSPA == srcIP {
				snap.SrcGratuitousARP300s++
			}
		}
		if obs.ARPOp != 0 && namesIP(obs, dstIP) {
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
	snap.SrcMACsPerIP, snap.SrcMACChurn300s, snap.SrcMACMismatch = t.ipMACLocked(scope, srcIP, srcMAC, at, ordinal)
	snap.DstMACsPerIP, snap.DstMACChurn300s, _ = t.ipMACLocked(scope, dstIP, dstMAC, at, ordinal)
	snap.SrcIPsPerMAC = t.macIPLocked(scope, srcMAC, at, ordinal)
	snap.DstIPsPerMAC = t.macIPLocked(scope, dstMAC, at, ordinal)
	return snap
}

func (t *Tracker) ipMACLocked(scope, ip, connMAC string, at int64, ordinal uint64) (macs, churn uint32, mismatch bool) {
	if ip == "" {
		return 0, 0, false
	}
	seen := map[string]struct{}{}
	last := ""
	for _, b := range t.binds {
		if b.scope != scope || b.ip != ip || !visible(at, ordinal, b.at, b.ordinal) {
			continue
		}
		seen[b.mac] = struct{}{}
		if last != "" && last != b.mac && inWindow(at, b.at) {
			churn++
		}
		last = b.mac
	}
	if connMAC != "" && last != "" && connMAC != last {
		mismatch = true
	}
	return uint32(len(seen)), churn, mismatch
}

func (t *Tracker) macIPLocked(scope, mac string, at int64, ordinal uint64) uint32 {
	if mac == "" {
		return 0
	}
	seen := map[string]struct{}{}
	for _, b := range t.binds {
		if b.scope != scope || b.mac != mac || !visible(at, ordinal, b.at, b.ordinal) {
			continue
		}
		seen[b.ip] = struct{}{}
	}
	return uint32(len(seen))
}
