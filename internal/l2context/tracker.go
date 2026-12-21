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

type storedObs struct {
	seq uint64
	obs Observation
	ips [3]string
	nip uint8
}

type storedBind struct {
	seq  uint64
	bind bindEvent
}

// Tracker stores bounded, ordinal-aware L2 evidence.
type Tracker struct {
	mu         sync.Mutex
	events     []storedObs
	binds      []storedBind
	eventHead  int
	eventN     int
	bindHead   int
	bindN      int
	nextSeq    uint64
	nextBind   uint64
	oldestSeq  uint64
	oldestBind uint64
	limit      int
	bindLimit  int
	incomplete bool
	byScope    map[string]*scopeLog
	byScopeIP  map[string]*arpLog
	byBindIP   map[string]*seqDeque
	byBindMAC  map[string]*seqDeque
}

func New() *Tracker {
	return newWithLimits(MaxEvents, MaxBindings)
}

func newWithLimits(eventLimit, bindLimit int) *Tracker {
	if eventLimit < 1 {
		eventLimit = 1
	}
	if bindLimit < 1 {
		bindLimit = 1
	}
	return &Tracker{
		events:     make([]storedObs, eventLimit),
		binds:      make([]storedBind, bindLimit),
		nextSeq:    1,
		nextBind:   1,
		oldestSeq:  1,
		oldestBind: 1,
		limit:      eventLimit,
		bindLimit:  bindLimit,
		byScope:    map[string]*scopeLog{},
		byScopeIP:  map[string]*arpLog{},
		byBindIP:   map[string]*seqDeque{},
		byBindMAC:  map[string]*seqDeque{},
	}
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

func namedIPs(obs Observation) (ips [3]string, n uint8) {
	add := func(ip string) {
		if ip == "" {
			return
		}
		for i := uint8(0); i < n; i++ {
			if ips[i] == ip {
				return
			}
		}
		ips[n] = ip
		n++
	}
	add(obs.SrcIP)
	add(obs.DstIP)
	add(obs.ARPSPA)
	return ips, n
}

func dequeOf(m map[string]*seqDeque, key string) *seqDeque {
	d := m[key]
	if d == nil {
		d = &seqDeque{}
		m[key] = d
	}
	return d
}

func scopeLogOf(m map[string]*scopeLog, key string) *scopeLog {
	d := m[key]
	if d == nil {
		d = &scopeLog{}
		m[key] = d
	}
	return d
}

func (t *Tracker) bindSlot(seq uint64) int {
	return (t.bindHead + int(seq-t.oldestBind)) % t.bindLimit
}

func (t *Tracker) bindBySeq(seq uint64) (bindEvent, bool) {
	if seq < t.oldestBind || seq >= t.nextBind {
		return bindEvent{}, false
	}
	return t.binds[t.bindSlot(seq)].bind, true
}

func (t *Tracker) evictOldestEvent() {
	old := t.events[t.eventHead]
	t.events[t.eventHead] = storedObs{}
	t.eventHead = (t.eventHead + 1) % t.limit
	t.eventN--
	t.oldestSeq++
	t.incomplete = true
	if d := t.byScope[old.obs.Scope]; d != nil {
		d.dropOlderThan(t.oldestSeq)
		if d.empty() {
			delete(t.byScope, old.obs.Scope)
		}
	}
	for i := uint8(0); i < old.nip; i++ {
		k := key2(old.obs.Scope, old.ips[i])
		if d := t.byScopeIP[k]; d != nil {
			d.dropOlderThan(t.oldestSeq)
			if d.empty() {
				delete(t.byScopeIP, k)
			}
		}
	}
}

func (t *Tracker) evictOldestBind() {
	old := t.binds[t.bindHead]
	t.binds[t.bindHead] = storedBind{}
	t.bindHead = (t.bindHead + 1) % t.bindLimit
	t.bindN--
	t.oldestBind++
	t.incomplete = true
	ipKey := key2(old.bind.scope, old.bind.ip)
	if d := t.byBindIP[ipKey]; d != nil {
		d.dropOlderThan(t.oldestBind)
		if d.empty() {
			delete(t.byBindIP, ipKey)
		}
	}
	macKey := key2(old.bind.scope, old.bind.mac)
	if d := t.byBindMAC[macKey]; d != nil {
		d.dropOlderThan(t.oldestBind)
		if d.empty() {
			delete(t.byBindMAC, macKey)
		}
	}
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
	if t.eventN >= t.limit {
		t.evictOldestEvent()
	}
	seq := t.nextSeq
	t.nextSeq++
	ips, nip := namedIPs(obs)
	slot := (t.eventHead + t.eventN) % t.limit
	t.events[slot] = storedObs{seq: seq, obs: obs, ips: ips, nip: nip}
	t.eventN++
	scopeLogOf(t.byScope, obs.Scope).push(scopeRec{
		seq: seq, at: obs.At, ordinal: obs.Ordinal,
		broadcast: obs.Broadcast, arpReply: obs.ARPOp == 2,
		unsolicited: obs.Gratuitous,
	})
	if obs.ARPOp != 0 {
		for i := uint8(0); i < nip; i++ {
			arpLogOf(t.byScopeIP, key2(obs.Scope, ips[i])).push(arpRec{
				seq: seq, at: obs.At, ordinal: obs.Ordinal,
				gratuitous: obs.Gratuitous && obs.ARPSPA == ips[i],
			})
		}
	}
	if obs.ARPOp != 0 && obs.ARPSPA != "" && obs.ARPSPA != "0.0.0.0" && obs.ARPSHA != "" {
		if t.bindN >= t.bindLimit {
			t.evictOldestBind()
		}
		bseq := t.nextBind
		t.nextBind++
		bslot := (t.bindHead + t.bindN) % t.bindLimit
		bind := bindEvent{at: obs.At, ordinal: obs.Ordinal, scope: obs.Scope, ip: obs.ARPSPA, mac: obs.ARPSHA}
		t.binds[bslot] = storedBind{seq: bseq, bind: bind}
		t.bindN++
		dequeOf(t.byBindIP, key2(obs.Scope, bind.ip)).push(bseq, bind.at)
		dequeOf(t.byBindMAC, key2(obs.Scope, bind.mac)).push(bseq, bind.at)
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
	var win scopeWindow
	if log := t.byScope[scope]; log != nil {
		win = log.query(at, ordinal)
	}
	t.countARP(&snap, scope, srcIP, at, ordinal, true)
	t.countARP(&snap, scope, dstIP, at, ordinal, false)
	snap.Broadcast300s = win.broadcasts
	snap.ARPReply300s = win.replies
	snap.UnsolicitedARP300s = win.unsol
	if win.lastAt > win.firstAt {
		snap.BroadcastRate = float64(win.broadcasts) / (float64(win.lastAt-win.firstAt) / 1e9)
	} else if win.broadcasts > 0 {
		snap.BroadcastRate = float64(win.broadcasts)
	}
	snap.SrcMACsPerIP, snap.SrcMACChurn300s, snap.SrcMACMismatch = t.ipMACLocked(scope, srcIP, srcMAC, at, ordinal)
	snap.DstMACsPerIP, snap.DstMACChurn300s, _ = t.ipMACLocked(scope, dstIP, dstMAC, at, ordinal)
	snap.SrcIPsPerMAC = t.macIPLocked(scope, srcMAC, at, ordinal)
	snap.DstIPsPerMAC = t.macIPLocked(scope, dstMAC, at, ordinal)
	return snap
}

func (t *Tracker) countARP(snap *Snapshot, scope, ip string, at int64, ordinal uint64, src bool) {
	if ip == "" {
		return
	}
	arp, grat := t.byScopeIP[key2(scope, ip)].query(at, ordinal)
	if src {
		snap.SrcARP300s = arp
		snap.SrcGratuitousARP300s = grat
		return
	}
	snap.DstARP300s = arp
	snap.DstGratuitousARP300s = grat
}

func (t *Tracker) ipMACLocked(scope, ip, connMAC string, at int64, ordinal uint64) (macs, churn uint32, mismatch bool) {
	if ip == "" {
		return 0, 0, false
	}
	seen := map[string]struct{}{}
	last := ""
	for _, seq := range t.byBindIP[key2(scope, ip)].live() {
		b, ok := t.bindBySeq(seq)
		if !ok || b.scope != scope || b.ip != ip || !visible(at, ordinal, b.at, b.ordinal) {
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
	for _, seq := range t.byBindMAC[key2(scope, mac)].live() {
		b, ok := t.bindBySeq(seq)
		if !ok || b.scope != scope || b.mac != mac || !visible(at, ordinal, b.at, b.ordinal) {
			continue
		}
		seen[b.ip] = struct{}{}
	}
	return uint32(len(seen))
}
