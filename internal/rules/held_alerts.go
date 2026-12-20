package rules

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/dreadl0ck/netcap/types"
)

// maxHeldAlerts bounds the alerts one replay engine holds; past it, new
// alerts are written at once and their repeats are not counted.
const maxHeldAlerts = 10_000

// heldAlert is a count_suppressed alert waiting for its dedupe window to close.
type heldAlert struct {
	alert   *types.Alert
	seq     uint64
	groups  map[string]bool // threshold groups listed in Examples
	omitted int
}

func heldKey(rule *Rule, key string) string { return rule.Name + "\x00" + key }

// hold keeps alert until its dedupe key alerts again or the replay finishes,
// writing the alert it replaces. It returns the number of alerts written.
func (e *Engine) hold(rule *Rule, key string, record types.AuditRecord, hit *thresholdHit, alert *types.Alert) (int, error) {
	e.mu.Lock()
	previous := e.held[heldKey(rule, key)]
	delete(e.held, heldKey(rule, key))
	full := len(e.held) >= maxHeldAlerts
	e.mu.Unlock()
	written := 0
	if previous != nil {
		if err := e.alertWriter.WriteAlert(previous.finish()); err != nil {
			return written, err
		}
		written++
	}
	if full {
		if err := e.alertWriter.WriteAlert(alert); err != nil {
			return written, err
		}
		return written + 1, nil
	}
	h := &heldAlert{alert: alert}
	if alert.Count == 0 {
		at := e.recordEvalTime(record)
		alert.Count, alert.FirstSeen, alert.LastSeen = 1, at, at
	}
	if extra := hit.extraGroup(rule); extra != "" {
		// The alert stands for every group of its dedupe key from now on.
		h.groups = map[string]bool{extra: true}
		alert.Examples = append(alert.Examples, extra)
		if wire, err := json.Marshal(map[string]any{"rule": rule.Name, "group": hit.dedupeGroup(rule)}); err == nil {
			alert.AggregateKey = string(wire)
		}
	}
	e.mu.Lock()
	if e.held == nil {
		e.held = make(map[string]*heldAlert)
	}
	e.heldSeq++
	h.seq = e.heldSeq
	e.held[heldKey(rule, key)] = h
	e.mu.Unlock()
	return written, nil
}

// mergeHeld adds a match that rule's cooldown suppressed to its held alert.
func (e *Engine) mergeHeld(rule *Rule, key string, record types.AuditRecord, hit *thresholdHit) {
	if !e.holdSuppressed || !rule.CountSuppressed || key == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	h := e.held[heldKey(rule, key)]
	if h == nil {
		return
	}
	a := h.alert
	first, last, count := e.recordEvalTime(record), e.recordEvalTime(record), uint64(1)
	if hit != nil && hit.count > 0 {
		first, last, count = hit.first, hit.last, uint64(hit.count)
	}
	a.Count += count
	a.FirstSeen, a.LastSeen = min(a.FirstSeen, first), max(a.LastSeen, last)
	if extra := hit.extraGroup(rule); extra != "" && !h.groups[extra] {
		if len(h.groups) < maxThresholdValues {
			h.groups[extra] = true
			a.Examples = append(a.Examples, extra)
		} else {
			h.omitted++
		}
	}
}

func (h *heldAlert) finish() *types.Alert {
	if h.omitted > 0 {
		wire, _ := json.Marshal(map[string]int{"omittedGroups": h.omitted})
		h.alert.Examples = append(h.alert.Examples, string(wire))
	}
	return h.alert
}

// flushHeld writes the held alerts in the order they were raised.
func (e *Engine) flushHeld() (int, error) {
	e.mu.Lock()
	held := make([]*heldAlert, 0, len(e.held))
	for _, h := range e.held {
		held = append(held, h)
	}
	e.held = nil
	e.mu.Unlock()
	sort.Slice(held, func(i, j int) bool { return held[i].seq < held[j].seq })
	for i, h := range held {
		if err := e.alertWriter.WriteAlert(h.finish()); err != nil {
			return i, fmt.Errorf("error writing alert: %w", err)
		}
	}
	return len(held), nil
}

// extraGroup renders the hit's group fields that are not dedupe_by fields:
// the part of a threshold group, such as a DNS name, that one alert per
// dedupe key lists rather than keys on.
func (h *thresholdHit) extraGroup(rule *Rule) string {
	if h == nil || len(h.group) == 0 {
		return ""
	}
	extra := map[string]string{}
	for field, value := range h.group {
		if !slices.Contains(rule.DedupeBy, field) {
			extra[field] = value
		}
	}
	if len(extra) == 0 {
		return ""
	}
	wire, err := json.Marshal(extra)
	if err != nil {
		return ""
	}
	return string(wire)
}

func (h *thresholdHit) dedupeGroup(rule *Rule) map[string]string {
	group := map[string]string{}
	for field, value := range h.group {
		if slices.Contains(rule.DedupeBy, field) {
			group[field] = value
		}
	}
	return group
}
