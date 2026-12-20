// Package dnscontext snapshots packet-ingress DNS evidence before dispatch.
// Workers never consult mutable cross-flow state when evaluating a record.
package dnscontext

import (
	"container/list"
	"net/netip"
	"strings"
	"sync"

	"github.com/dreadl0ck/netcap/internal/dnsaudit"
	"github.com/dreadl0ck/netcap/types"
)

const MaxEntries = 65536
const MaxWindowNS int64 = 3600e9
const NXDomainWindowNS int64 = 300e9
const MaxNXDomainEvents = 65536

type Snapshot struct {
	Name             string
	AnsweredAt       int64
	State            string
	TTL              uint32
	Entropy          float64
	HasPriorDNS      bool
	NXDomainHost300s int32
}

type answer struct {
	key       string
	name      string
	at, until int64
	ttl       uint32
	entropy   float64
}

type nxEvent struct {
	scope, host string
	at          int64
	ordinal     uint64
}

type Tracker struct {
	mu      sync.Mutex
	pairing *dnsaudit.DNSTransactionTracker
	answers map[string]*list.Element
	order   *list.List
	limit   int
	nx      []nxEvent
	nxLimit int
	now     int64
	ordinal uint64
}

func New() *Tracker {
	return &Tracker{pairing: dnsaudit.NewPacketTracker(), answers: make(map[string]*list.Element), order: list.New(), limit: MaxEntries, nxLimit: MaxNXDomainEvents}
}

func key(scope, client, destination string) string {
	return scope + "\x00" + client + "\x00" + destination
}

// TTLBucket maps a resolved TTL onto a compact ordinal category.
func TTLBucket(ttl uint32, resolved bool) int32 {
	if !resolved {
		return 0
	}
	switch {
	case ttl == 0:
		return 1
	case ttl <= 60:
		return 2
	case ttl <= 300:
		return 3
	case ttl <= 3600:
		return 4
	default:
		return 5
	}
}

// Observe accepts UDP DNS records in ingress order. Unsolicited, late,
// reordered and failed responses never create resolution context.
func (t *Tracker) Observe(record *types.DNS, scope string) {
	t.ObserveOrdinal(record, scope, 0)
}

// ObserveOrdinal records DNS evidence with the admitting input packet ordinal.
func (t *Tracker) ObserveOrdinal(record *types.DNS, scope string, ordinal uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pairing.ObserveScoped(record, scope)
	if record.Timestamp >= t.now {
		t.now = record.Timestamp
	}
	if ordinal > t.ordinal {
		t.ordinal = ordinal
	}
	t.observeNXDomain(record, scope, ordinal)
	if !record.QR || record.TC || record.ResponseCode != 0 || record.TransactionStatus != dnsaudit.DNSStatusAnswered || len(record.Questions) != 1 || record.Questions[0] == nil || record.Questions[0].Class != 1 {
		return
	}
	name := strings.ToLower(strings.TrimSuffix(record.Questions[0].Name, "."))
	if name == "" || len(name) > 253 || !asciiName(record.Questions[0].Name) {
		return
	}
	entropy := dnsaudit.QueryNameEntropy(name)
	for _, rr := range record.Answers {
		if rr == nil || (rr.Type != 1 && rr.Type != 28) || rr.Class != 1 || rr.Type != record.Questions[0].Type || !asciiName(rr.Name) || strings.ToLower(strings.TrimSuffix(rr.Name, ".")) != name {
			continue
		}
		ip, err := netip.ParseAddr(rr.IP)
		if err != nil {
			continue
		}
		window := int64(rr.TTL) * 1e9
		if window > MaxWindowNS {
			window = MaxWindowNS
		}
		if record.Timestamp > (1<<63-1)-window {
			continue
		}
		k := key(scope, record.DstIP, ip.Unmap().String())
		entry := answer{key: k, name: name, at: record.Timestamp, until: record.Timestamp + window, ttl: rr.TTL, entropy: entropy}
		if existing := t.answers[k]; existing != nil {
			existing.Value = entry
			t.order.MoveToBack(existing)
		} else {
			if len(t.answers) >= t.limit {
				oldest := t.order.Front()
				delete(t.answers, oldest.Value.(answer).key)
				t.order.Remove(oldest)
			}
			t.answers[k] = t.order.PushBack(entry)
		}
	}
}

func (t *Tracker) observeNXDomain(record *types.DNS, scope string, ordinal uint64) {
	if !record.QR || record.ResponseCode != 3 || record.DstIP == "" {
		return
	}
	if record.TransactionStatus != dnsaudit.DNSStatusAnswered && record.TransactionStatus != dnsaudit.DNSStatusLate {
		return
	}
	if len(t.nx) >= t.nxLimit {
		t.nx = append([]nxEvent(nil), t.nx[1:]...)
	}
	t.nx = append(t.nx, nxEvent{scope: scope, host: record.DstIP, at: record.Timestamp, ordinal: ordinal})
}

// Lookup returns a value, not a pointer into the tracker. Its lifetime is the
// first packet's lifetime, independent of subsequent answers or eviction.
func asciiName(name string) bool {
	for i := range name {
		if name[i] < 33 || name[i] > 126 {
			return false
		}
	}
	return true
}

func (t *Tracker) Lookup(scope, source, destination string, at int64) Snapshot {
	return t.LookupOrdinal(scope, source, destination, at, 0)
}

// LookupOrdinal returns causal DNS context at packet time and ordinal.
func (t *Tracker) LookupOrdinal(scope, source, destination string, at int64, ordinal uint64) Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	snap := t.lookupLocked(scope, source, destination, at)
	if snap.State != "resolved" {
		if reverse := t.lookupLocked(scope, destination, source, at); reverse.State == "resolved" {
			snap = reverse
		}
	}
	snap.NXDomainHost300s = t.nxdomainLocked(scope, source, at, ordinal)
	return snap
}

func (t *Tracker) lookupLocked(scope, source, destination string, at int64) Snapshot {
	missing := Snapshot{State: "unobserved"}
	entry := t.answers[key(scope, source, destination)]
	if entry == nil {
		return missing
	}
	a := entry.Value.(answer)
	if at < a.at || at > a.until {
		return missing
	}
	return Snapshot{Name: a.name, AnsweredAt: a.at, State: "resolved", TTL: a.ttl, Entropy: a.entropy, HasPriorDNS: true}
}

// NXDomainCount is the causal 300s NXDOMAIN total for host at or before at/ordinal.
func (t *Tracker) NXDomainCount(scope, host string, at int64, ordinal uint64) int32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.nxdomainLocked(scope, host, at, ordinal)
}

func (t *Tracker) nxdomainLocked(scope, host string, at int64, ordinal uint64) int32 {
	if host == "" {
		return 0
	}
	var n int32
	windowStart := at - NXDomainWindowNS
	for _, event := range t.nx {
		if event.scope != scope || event.host != host {
			continue
		}
		if ordinal > 0 && event.ordinal > ordinal {
			continue
		}
		if event.at > at || event.at <= windowStart {
			continue
		}
		n++
	}
	return n
}

// Clock returns the latest observed DNS timestamp and ordinal.
func (t *Tracker) Clock() (int64, uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.now, t.ordinal
}

// ContextRecord converts a snapshot into the Connection DNSContext message.
func ContextRecord(s Snapshot) *types.ConnectionDNSContext {
	return &types.ConnectionDNSContext{
		HasPriorDNS:      s.HasPriorDNS,
		DNSTTLBucket:     TTLBucket(s.TTL, s.HasPriorDNS),
		ResolvedTTL:      s.TTL,
		DNSQNameEntropy:  s.Entropy,
		NXDomainHost300S: s.NXDomainHost300s,
	}
}
