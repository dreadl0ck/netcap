package rules

import (
	"container/list"
	"slices"
	"strconv"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

// maxDedupeKeys bounds each rule's dedupe_by state; evicting a key only lets
// that key alert again.
const maxDedupeKeys = 100_000

type dedupeState struct {
	seen map[string]*list.Element
	lru  *list.List // front is least recently alerted
}

type dedupeEntry struct {
	key string
	at  int64
}

var credentialEndpointKey = []string{"SrcIP", "DstIP", "User", "Service"}

// ruleDedupe reports whether rule already alerted for this record's dedupe_by
// key within its window, and returns the key. Records missing a key field are
// not deduplicated and return "".
func (e *Engine) ruleDedupe(rule *Rule, record types.AuditRecord, scope string) (bool, string) {
	key, ok := sequenceKey(record, rule.DedupeBy)
	if ok && rule.FoldCase {
		key = foldASCII(key)
	}
	if secret, isSecret := record.(*types.Secret); isSecret && slices.Equal(rule.DedupeBy, credentialEndpointKey) {
		src, dst := secret.Src(), secret.Dst()
		ok = src != "" && dst != "" && secret.Service != ""
		key = strconv.Quote(src) + ":" + strconv.Quote(dst) + ":" + strconv.Quote(secret.User) + ":" + strconv.Quote(secret.Service)
	}
	if flow, isFlow := record.(*types.Connection); isFlow && slices.Equal(rule.DedupeBy, flowServiceKey) {
		if rule.EffectiveKind() == KindInventory {
			ok = flow.DstIP != "" && flow.DstPort != ""
			key = strconv.Quote(flow.NetworkScope) + ":" + strconv.Quote(flow.DstIP) + ":" + strconv.Quote(flow.DstPort)
		} else if flow.ObservationID != "" {
			key, ok = "observation:"+flow.ObservationID, true
		} else if ok {
			key = strconv.Quote(flow.NetworkScope) + ":" + key
		}
	}
	if scope != "" {
		key = strconv.Quote(scope) + ":" + key
	}
	if !ok || len(key) > 4096 {
		return false, ""
	}
	now := e.recordEvalTime(record)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dedupe == nil {
		e.dedupe = make(map[string]*dedupeState)
	}
	state := e.dedupe[rule.Name]
	if state == nil {
		state = &dedupeState{seen: make(map[string]*list.Element), lru: list.New()}
		e.dedupe[rule.Name] = state
	}
	if elem := state.seen[key]; elem != nil {
		entry := elem.Value.(*dedupeEntry)
		window := int64(rule.DedupeWindow) * int64(time.Second)
		if window == 0 || now >= entry.at && uint64(now)-uint64(entry.at) < uint64(window) || now < entry.at {
			return true, key
		}
		entry.at = now
		state.lru.MoveToBack(elem)
		return false, key
	}
	for len(state.seen) >= maxDedupeKeys {
		front := state.lru.Front()
		delete(state.seen, front.Value.(*dedupeEntry).key)
		state.lru.Remove(front)
	}
	state.seen[key] = state.lru.PushBack(&dedupeEntry{key: key, at: now})
	return false, key
}
