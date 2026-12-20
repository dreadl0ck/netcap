/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package rules

import (
	"container/list"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"sync"
	"time"

	"github.com/dreadl0ck/netcap/internal/filter"
	"github.com/dreadl0ck/netcap/internal/firewall"
	"github.com/dreadl0ck/netcap/internal/performance"
	"github.com/dreadl0ck/netcap/types"
)

// Engine manages rules and evaluates them against audit records.
type Engine struct {
	generationMu          sync.RWMutex // A record finishes in one configuration/state generation.
	generation            uint64
	config                *Config
	plan                  map[types.Type][]*Rule
	alertWriter           AlertWriter
	clock                 func() time.Time
	projectReplayEvidence bool

	// Deduplication tracking
	recentAlerts map[string]int64 // map[alertKey]lastSeen
	dedupWindow  time.Duration
	mu           sync.RWMutex

	// Rate limiting
	ruleCounters map[string]*rateCounter
	rateLimit    int // max alerts per minute per rule

	// Threshold tracking
	thresholdTrackers map[string]*thresholdTracker // map[ruleName]tracker

	// Distinct-cardinality tracking: map[ruleName]tracker. Each tracker keys on
	// source IP and records the last-seen time of each distinct field value.
	distinctTrackers map[string]*distinctTracker

	// Sequence tracking: map[ruleName]tracker. Each tracker records when a
	// group last produced a record matching the rule's precondition.
	sequenceTrackers map[string]*sequenceTracker
	scopedCounts     map[string]*scopedCount
	scopedJoins      map[string]*scopedJoin
	scopedEntries    int
	// grouped counts group_by thresholds evaluated without a capture scope.
	grouped map[string]*groupedThresholds
	// dedupe holds dedupe_by keys per rule.
	dedupe  map[string]*dedupeState
	ordered *OrderedStream
	// held keeps count_suppressed alerts during replay (holdSuppressed).
	held           map[string]*heldAlert
	heldSeq        uint64
	holdSuppressed bool

	// Performance tracking
	perfTracker *performance.Tracker

	// Firewall manager for response actions
	firewallManager *firewall.Manager

	// Response action statistics
	actionStats *ActionStats
}

// ActionStats tracks response action statistics.
type ActionStats struct {
	mu              sync.Mutex
	ActionsExecuted uint64
	ActionsSuccess  uint64
	ActionsFailed   uint64
	IPsBlocked      uint64
}

// rateCounter tracks alert counts for rate limiting.
type rateCounter struct {
	count       int
	windowStart time.Time
	mu          sync.Mutex
}

func (e *Engine) now() time.Time {
	if e.clock != nil {
		return e.clock()
	}
	return time.Now()
}

// thresholdTracker tracks rule matches for threshold-based alerting.
type thresholdTracker struct {
	matches []int64 // timestamps of matches
	mu      sync.Mutex
}

// distinctTracker tracks distinct field values per source IP for
// cardinality-based (fan-out) detection. seen[srcIP][distinctValue] = lastSeenNanos.
// Sources are bounded: the least recently seen source is evicted first.
type distinctTracker struct {
	seen      map[string]map[string]int64
	order     *list.List // source IPs, least recently seen first
	elems     map[string]*list.Element
	evictions uint64
	evalCount uint64 // number of evaluations, used to schedule periodic sweeps
	mu        sync.Mutex
}

// maxDistinctSources bounds per-rule distinct state; a spoofed-source SYN
// flood otherwise grows it without limit.
const maxDistinctSources = 100_000

func (t *distinctTracker) touch(src string) {
	if t.order == nil {
		t.order, t.elems = list.New(), make(map[string]*list.Element)
	}
	if elem, ok := t.elems[src]; ok {
		t.order.MoveToBack(elem)
		return
	}
	t.elems[src] = t.order.PushBack(src)
}

func (t *distinctTracker) remove(src string) {
	delete(t.seen, src)
	if elem, ok := t.elems[src]; ok {
		t.order.Remove(elem)
		delete(t.elems, src)
	}
}

// NewEngine creates a new rules engine with the given configuration and alert writer.
// rulesPath can be a path to a single YAML file or a directory containing multiple YAML files.
func NewEngine(rulesPath string, alertWriter AlertWriter) (*Engine, error) {
	if alertWriter == nil {
		return nil, fmt.Errorf("alert writer cannot be nil")
	}
	config, err := LoadConfig(rulesPath)
	if err != nil {
		return nil, err
	}
	return NewEngineFromConfig(config, alertWriter)
}

// LoadConfig loads and migrates a saved rule pack, or selects the embedded pack.
func LoadConfig(rulesPath string) (*Config, error) {
	if rulesPath == "embedded" {
		return LoadEmbeddedRules()
	}

	// Check if path is a directory or file
	info, err := os.Stat(rulesPath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat rules path: %w", err)
	}

	var config *Config
	if info.IsDir() {
		config, err = LoadRulesFromDirectory(rulesPath)
	} else {
		config, err = LoadRulesFromFile(rulesPath)
	}

	if err != nil {
		return nil, err
	}
	if config, err = MigrateSavedDefaults(config); err != nil {
		return nil, err
	}
	if config.CaptureTime == nil {
		for _, rule := range config.Rules {
			if rule.Enabled && rule.Sequence != nil && rule.Sequence.AfterType != "" {
				return nil, fmt.Errorf("scoped capture rules require capture_time scope/lateness configuration")
			}
		}
	}

	return config, nil
}

// NewEngineFromConfig creates a new rules engine from an existing configuration.
// This allows creating an engine without reading from a file.
func NewEngineFromConfig(config *Config, alertWriter AlertWriter) (*Engine, error) {
	if alertWriter == nil {
		return nil, fmt.Errorf("alert writer cannot be nil")
	}

	owned, err := cloneRuleConfig(config)
	if err != nil {
		return nil, err
	}
	config = owned
	// Compile only the engine-owned snapshot.
	if err := CompileRules(config); err != nil {
		return nil, err
	}

	engine := &Engine{
		generation:        1,
		config:            config,
		plan:              compiledRulePlan(config),
		alertWriter:       alertWriter,
		clock:             time.Now,
		recentAlerts:      make(map[string]int64),
		dedupWindow:       5 * time.Minute, // Default 5 minute deduplication window
		ruleCounters:      make(map[string]*rateCounter),
		rateLimit:         100, // Default 100 alerts per minute per rule
		thresholdTrackers: make(map[string]*thresholdTracker),
		distinctTrackers:  make(map[string]*distinctTracker),
		sequenceTrackers:  make(map[string]*sequenceTracker),
		actionStats:       &ActionStats{},
	}

	if c := config.CaptureTime; c != nil {
		engine.ordered = &OrderedStream{engine: engine, scope: c.Scope, lateness: int64(c.LatenessSeconds) * int64(time.Second)}
	}
	return engine, nil
}

// SetFirewallManager sets the firewall manager for response actions.
// If not set, iptables-based response actions will be skipped.
func (e *Engine) SetFirewallManager(manager *firewall.Manager) {
	e.generationMu.Lock()
	defer e.generationMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.firewallManager = manager
}

// GetFirewallManager returns the current firewall manager.
func (e *Engine) GetFirewallManager() *firewall.Manager {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.firewallManager
}

// SetDeduplicationWindow configures the time window for alert deduplication.
func (e *Engine) SetDeduplicationWindow(d time.Duration) {
	e.generationMu.Lock()
	defer e.generationMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dedupWindow = d
}

// SetRateLimit configures the maximum number of alerts per minute per rule.
func (e *Engine) SetRateLimit(limit int) {
	e.generationMu.Lock()
	defer e.generationMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rateLimit = limit
}

// SetPerformanceTracker sets the performance tracker for collecting metrics.
func (e *Engine) SetPerformanceTracker(tracker *performance.Tracker) {
	e.generationMu.Lock()
	defer e.generationMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.perfTracker = tracker
}

// Evaluate evaluates all applicable rules against an audit record.
// It returns the number of alerts generated.
func (e *Engine) Evaluate(record types.AuditRecord) (int, error) {
	if e.ordered != nil {
		return e.ordered.observe(record)
	}
	return e.EvaluateScoped("", record)
}

// EvaluateObserved retains the observed interface/encapsulation scope inside the
// declared source timeline. The declaration alone cannot isolate mixed inputs.
func (e *Engine) EvaluateObserved(scope string, record types.AuditRecord) (int, error) {
	if e.ordered == nil {
		return e.Evaluate(record)
	}
	if err := requireScope(scope, record); err != nil {
		return 0, err
	}
	key := sha256.Sum256([]byte(scopedKey(e.ordered.scope, "observation", scope)))
	return e.ordered.observeScoped(fmt.Sprintf("%x", key), record)
}

func (e *Engine) AppliesTo(record types.AuditRecord) bool {
	e.generationMu.RLock()
	defer e.generationMu.RUnlock()
	if e.plan != nil {
		return len(e.plan[record.NetcapType()]) != 0
	}
	for _, rule := range e.config.Rules {
		if !rule.Enabled {
			continue
		}
		typ, _ := parseRecordType(rule.Type)
		if typ == record.NetcapType() {
			return true
		}
		if rule.Sequence != nil && rule.Sequence.AfterType != "" {
			typ, _ = parseRecordType(rule.Sequence.AfterType)
			if typ == record.NetcapType() {
				return true
			}
		}
	}
	return false
}

// EvaluateScoped evaluates ordered records in an explicit capture/source scope.
// Use OrderedStream for bounded reordering; unscoped legacy rules retain their API.
func (e *Engine) EvaluateScoped(scope string, record types.AuditRecord) (int, error) {
	e.generationMu.RLock()
	defer e.generationMu.RUnlock()
	if isNilAuditRecord(record) {
		return 0, fmt.Errorf("nil audit record")
	}
	recordType := record.NetcapType()
	alertCount := 0
	var environment map[string]any

	for _, rule := range e.rulesFor(recordType) {
		if !rule.Enabled {
			continue
		}
		var joinSatisfied bool
		var contributors []string
		if rule.Sequence != nil && rule.Sequence.AfterType != "" {
			var err error
			joinSatisfied, contributors, err = e.crossSequence(scope, rule, record)
			if err != nil {
				return alertCount, err
			}
		}

		// Check if rule applies to this record type
		if rule.compiledType != recordType {
			continue
		}

		// Start timing for this rule
		ruleStart := time.Now()

		// Evaluate the rule
		if environment == nil {
			environment = filter.CreateEnvironment(record)
		}
		matched, err := filter.EvaluateEnvironment(rule.compiled, environment)
		if err != nil {
			return alertCount, fmt.Errorf("error evaluating rule %s: %w", rule.Name, err)
		}
		var alert *types.Alert
		if matched {
			alert = &types.Alert{RuleName: rule.Name, SrcIP: record.Src(), DstIP: record.Dst(), RecordType: recordType.String()}
		}
		alertGenerated := false
		var hit *thresholdHit
		var dedupeKey string
		var duplicate bool

		// Ordered correlation gate. This runs for every record of the rule's
		// type, not only matching ones: the earlier record of a sequence
		// usually does not match the rule's own expression.
		sequenceSatisfied := true
		if rule.Sequence != nil && rule.Sequence.AfterType == "" {
			sequenceSatisfied, err = e.checkSequence(rule, record)
			if err != nil {
				return alertCount, err
			}
		}
		if rule.Sequence != nil && rule.Sequence.AfterType != "" {
			sequenceSatisfied = joinSatisfied
		}

		if alert != nil {
			// Applied before threshold and distinct counting so those only
			// ever see completed sequences.
			if !sequenceSatisfied {
				matched = true
				alertGenerated = false
				if e.perfTracker != nil {
					e.perfTracker.RecordRuleExecution(rule.Name, time.Since(ruleStart), matched, alertGenerated)
				}
				continue
			}

			// Check distinct-cardinality threshold first (fan-out detection):
			// count DISTINCT values of DistinctField per source within the window.
			if rule.DistinctField != "" {
				reached := e.checkDistinctThresholdHit(rule, record)
				hit = reached
				if reached == nil {
					matched = true
					alertGenerated = false
					if e.perfTracker != nil {
						e.perfTracker.RecordRuleExecution(rule.Name, time.Since(ruleStart), matched, alertGenerated)
					}
					continue
				}
				if len(rule.DedupeBy) > 0 {
					if duplicate, dedupeKey = e.ruleDedupe(rule, record, scope); duplicate {
						e.mergeHeld(rule, dedupeKey, record, hit)
						continue
					}
				}
			} else if rule.Threshold > 1 {
				// Check threshold - if rule has threshold > 1, track matches
				if len(rule.GroupBy) > 0 && scope == "" {
					hit = e.groupedThresholdHit(rule, record)
				} else if len(rule.GroupBy) > 0 {
					hit, err = e.scopedThresholdHit(scope, rule, record)
					if err != nil {
						return alertCount, err
					}
				} else {
					hit = e.checkThresholdHit(rule, record)
				}
				if hit == nil {
					// Threshold not reached yet, don't generate alert
					matched = true
					alertGenerated = false
					if e.perfTracker != nil {
						e.perfTracker.RecordRuleExecution(rule.Name, time.Since(ruleStart), matched, alertGenerated)
					}
					continue
				}
				if len(rule.DedupeBy) > 0 {
					if duplicate, dedupeKey = e.ruleDedupe(rule, record, scope); duplicate {
						e.mergeHeld(rule, dedupeKey, record, hit)
						if e.perfTracker != nil {
							e.perfTracker.RecordRuleExecution(rule.Name, time.Since(ruleStart), true, false)
						}
						continue
					}
				}
			} else if len(rule.DedupeBy) > 0 {
				if duplicate, dedupeKey = e.ruleDedupe(rule, record, scope); duplicate {
					e.mergeHeld(rule, dedupeKey, record, hit)
					matched = true
					alertGenerated = false
					if e.perfTracker != nil {
						e.perfTracker.RecordRuleExecution(rule.Name, time.Since(ruleStart), matched, alertGenerated)
					}
					continue
				}
			} else if scope == "" && (rule.Sequence == nil || rule.Sequence.AfterType == "") {
				// Check deduplication only for non-threshold rules
				if e.isDuplicate(alert, e.recordEvalTime(record)) {
					matched = true
					alertGenerated = false
					if e.perfTracker != nil {
						e.perfTracker.RecordRuleExecution(rule.Name, time.Since(ruleStart), matched, alertGenerated)
					}
					continue
				}
			}

			// Check rate limiting
			if scope == "" && len(rule.GroupBy) == 0 && (rule.Sequence == nil || rule.Sequence.AfterType == "") && e.isRateLimited(rule.Name, time.Unix(0, e.recordEvalTime(record))) {
				matched = true
				alertGenerated = false
				if e.perfTracker != nil {
					e.perfTracker.RecordRuleExecution(rule.Name, time.Since(ruleStart), matched, alertGenerated)
				}
				continue
			}

			// Write the alert
			alert, err = createRuleAlert(rule, record, rule.compiledDigest, e.projectReplayEvidence)
			if err != nil {
				return alertCount, err
			}
			if scope != "" {
				alert.MatchedRecord = scopedProjection(record)
			}
			hit.annotate(rule, alert)
			if len(contributors) > 0 {
				alert.Notes = joinEvidence(scope, contributors)
			}
			alert.Response = responseIntent(rule, record)
			if e.holdSuppressed && rule.CountSuppressed && dedupeKey != "" {
				written, err := e.hold(rule, dedupeKey, record, hit, alert)
				alertCount += written
				if err != nil {
					return alertCount, fmt.Errorf("error writing alert: %w", err)
				}
			} else {
				err = e.alertWriter.WriteAlert(alert)
				if err != nil {
					return alertCount, fmt.Errorf("error writing alert: %w", err)
				}
				alertCount++
			}
			alertGenerated = true

			// Execute response actions
			if len(rule.Actions) > 0 {
				e.executeResponseActions(rule, record, alert)
			}
		}

		// Record per-rule metrics if performance tracker is set
		if e.perfTracker != nil {
			e.perfTracker.RecordRuleExecution(rule.Name, time.Since(ruleStart), matched, alertGenerated)
		}
	}

	return alertCount, nil
}

func isNilAuditRecord(record types.AuditRecord) bool {
	v := reflect.ValueOf(record)
	return !v.IsValid() || v.Kind() == reflect.Pointer && v.IsNil()
}

// isDuplicate checks if an alert is a duplicate within the deduplication window.
func (e *Engine) isDuplicate(alert *types.Alert, now int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Create a key for deduplication
	key := fmt.Sprintf("%s:%s:%s:%s", alert.RuleName, alert.SrcIP, alert.DstIP, alert.RecordType)

	lastSeen, exists := e.recentAlerts[key]

	if exists {
		// Check if within deduplication window
		if now < lastSeen || (e.dedupWindow > 0 && uint64(now)-uint64(lastSeen) < uint64(e.dedupWindow)) {
			return true
		}
	}

	// Update last seen time
	e.recentAlerts[key] = now

	// Cleanup old entries (every 100 alerts)
	if len(e.recentAlerts)%100 == 0 {
		e.cleanupRecentAlerts(now)
	}

	return false
}

// cleanupRecentAlerts removes old entries from the deduplication map.
func (e *Engine) cleanupRecentAlerts(now int64) {
	for key, lastSeen := range e.recentAlerts {
		if now >= lastSeen && (e.dedupWindow < 0 || uint64(now)-uint64(lastSeen) > uint64(e.dedupWindow)) {
			delete(e.recentAlerts, key)
		}
	}
}

// recordEvalTime returns the timestamp used for windowed threshold math. It
// prefers the record's own timestamp (so windows behave correctly on offline
// PCAP replay) and falls back to the engine clock when the record has no time.
func (e *Engine) recordEvalTime(record types.AuditRecord) int64 {
	if record != nil {
		if ts := record.Time(); ts != 0 {
			return ts
		}
	}
	return e.now().UnixNano()
}

// checkThreshold tracks rule matches and reports the hit when the threshold is reached.
func (e *Engine) checkThresholdHit(rule *Rule, record types.AuditRecord) *thresholdHit {
	e.mu.Lock()
	tracker, exists := e.thresholdTrackers[rule.Name]
	if !exists {
		tracker = &thresholdTracker{
			matches: make([]int64, 0),
		}
		e.thresholdTrackers[rule.Name] = tracker
	}
	e.mu.Unlock()

	tracker.mu.Lock()
	defer tracker.mu.Unlock()

	// Use the record's own timestamp so time windows are correct on offline
	// PCAP replay (not just live capture).
	now := e.recordEvalTime(record)

	// Handle edge case: threshold <= 0 should never trigger
	if rule.Threshold <= 0 {
		return nil
	}

	windowNanos := int64(rule.thresholdWindowSeconds()) * int64(time.Second)

	// Removing future matches before appending keeps the window sorted.
	matches := tracker.matches
	if n := len(matches); n > 0 && matches[n-1] > now {
		matches = matches[:sort.Search(n, func(i int) bool { return matches[i] > now })]
	}
	if len(matches) > 0 && uint64(now)-uint64(matches[0]) > uint64(windowNanos) {
		first := sort.Search(len(matches), func(i int) bool {
			return uint64(now)-uint64(matches[i]) <= uint64(windowNanos)
		})
		matches = matches[:copy(matches, matches[first:])]
	}
	tracker.matches = append(matches, now)

	// Check if threshold is reached
	if len(tracker.matches) >= rule.Threshold {
		hit := &thresholdHit{count: len(tracker.matches), first: tracker.matches[0], last: tracker.matches[len(tracker.matches)-1]}
		tracker.matches = nil
		return hit
	}
	return nil
}

// checkDistinctThreshold implements cardinality-based (fan-out) detection. It
// counts the number of DISTINCT values of rule.DistinctField observed for the
// record's source IP within the threshold window, and returns true once that
// count reaches DistinctThreshold. This detects the AA26-231A "one source
// touching many distinct controllers" enumeration shape.
func (e *Engine) checkDistinctThresholdHit(rule *Rule, record types.AuditRecord) *thresholdHit {
	e.mu.Lock()
	tracker, exists := e.distinctTrackers[rule.Name]
	if !exists {
		tracker = &distinctTracker{
			seen: make(map[string]map[string]int64),
		}
		e.distinctTrackers[rule.Name] = tracker
	}
	e.mu.Unlock()

	// Distinct threshold defaults to 2 when a distinct field is configured.
	threshold := rule.DistinctThreshold
	if threshold <= 1 {
		threshold = 2
	}

	windowNanos := int64(rule.thresholdWindowSeconds()) * int64(time.Second)

	src := record.Src()
	value := extractStringField(record, rule.DistinctField)
	if value == "" {
		// Nothing to count on this record.
		return nil
	}

	now := e.recordEvalTime(record)

	tracker.mu.Lock()
	defer tracker.mu.Unlock()

	values, ok := tracker.seen[src]
	if !ok {
		// The least recently seen source is evicted; stale sources sort first.
		for len(tracker.seen) >= maxDistinctSources && tracker.order != nil && tracker.order.Len() > 0 {
			tracker.remove(tracker.order.Front().Value.(string))
			tracker.evictions++
		}
		values = make(map[string]int64)
		tracker.seen[src] = values
	}
	tracker.touch(src)

	// Record/refresh this distinct value's last-seen time.
	if ts, ok := values[value]; !ok || now > ts {
		values[value] = now
	}

	// The window ends at the newest observation, not at this record: capture
	// workers deliver records out of timestamp order.
	latest := now
	for _, ts := range values {
		latest = max(latest, ts)
	}
	count := 0
	for v, ts := range values {
		if uint64(latest)-uint64(ts) > uint64(windowNanos) {
			delete(values, v)
			continue
		}
		count++
	}

	if count >= threshold {
		hit := distinctHit(src, values)
		// Reset this source's set so the alert re-arms for the next window.
		tracker.remove(src)
		return hit
	}

	// Periodically sweep sources whose entire value-set has aged out of the
	// window. The just-added value is always live, so the current source is
	// never empty here; idle/one-off sources that stop appearing are reclaimed
	// by this sweep, bounding memory on networks with many distinct sources.
	tracker.evalCount++
	if tracker.evalCount%distinctSweepInterval == 0 {
		tracker.sweep(now, windowNanos)
	}

	return nil
}

// distinctSweepInterval controls how often checkDistinctThreshold performs a
// full sweep of aged-out sources (every N evaluations).
const distinctSweepInterval = 1024

// sweep removes sources whose value-sets are entirely outside the window.
// Callers must hold t.mu.
func (t *distinctTracker) sweep(now, windowNanos int64) {
	for src, values := range t.seen {
		for v, ts := range values {
			if ts <= now && uint64(now)-uint64(ts) > uint64(windowNanos) {
				delete(values, v)
			}
		}
		if len(values) == 0 {
			t.remove(src)
		}
	}
}

// extractStringField renders a field path (see fieldPathType) of the audit
// record as a string. Supports string and integer leaves.
func extractStringField(record types.AuditRecord, fieldName string) string {
	return fieldPathValue(reflect.ValueOf(record), fieldName)
}

// isRateLimited checks if a rule has exceeded its rate limit.
func (e *Engine) isRateLimited(ruleName string, now time.Time) bool {
	e.mu.Lock()
	counter, exists := e.ruleCounters[ruleName]
	if !exists {
		counter = &rateCounter{
			count:       0,
			windowStart: now,
		}
		e.ruleCounters[ruleName] = counter
	}
	e.mu.Unlock()

	counter.mu.Lock()
	defer counter.mu.Unlock()

	// Reset counter if window has passed
	if now.Sub(counter.windowStart) >= time.Minute {
		counter.count = 0
		counter.windowStart = now
	}

	// Check if rate limit exceeded
	if counter.count >= e.rateLimit {
		return true
	}

	counter.count++
	return false
}

// GetStats returns statistics about the engine.
func (e *Engine) GetStats() map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()

	enabledRules := 0
	thresholdRules := 0
	for _, rule := range e.config.Rules {
		if rule.Enabled {
			enabledRules++
		}
		if rule.Threshold > 1 {
			thresholdRules++
		}
	}

	return map[string]any{
		"scoped_groups":          len(e.scopedCounts) + len(e.scopedJoins),
		"scoped_pending_matches": e.scopedEntries,
		"config_generation":      e.generation,
		"reload_state_policy":    "reset-on-reload",
		"total_rules":            len(e.config.Rules),
		"enabled_rules":          enabledRules,
		"threshold_rules":        thresholdRules,
		"recent_alerts":          len(e.recentAlerts),
		"dedup_window":           e.dedupWindow.String(),
		"rate_limit":             e.rateLimit,
		"tracked_thresholds":     len(e.thresholdTrackers),
		"tracked_distinct":       len(e.distinctTrackers),
		"distinct_evictions":     e.distinctEvictions(),
		"grouped_groups":         groupedLen(e.grouped),
		"grouped_evictions":      groupedEvictions(e.grouped),
		"tracked_sequences":      len(e.sequenceTrackers),
	}
}

// UpdateConfig updates the rules configuration in memory.
// A successful reload resets thresholds, sequences, distinct counts, dedup and rate limits.
func (e *Engine) UpdateConfig(config *Config) error {
	owned, err := cloneRuleConfig(config)
	if err != nil {
		return err
	}
	if err := CompileRules(owned); err != nil {
		return fmt.Errorf("failed to compile rules: %w", err)
	}
	if e.ordered != nil {
		e.ordered.mu.Lock()
		defer e.ordered.mu.Unlock()
		if owned.CaptureTime == nil || owned.CaptureTime.Scope != e.ordered.scope || int64(owned.CaptureTime.LatenessSeconds)*int64(time.Second) != e.ordered.lateness {
			return fmt.Errorf("capture_time scope/lateness cannot change during an engine lifetime")
		}
		if e.ordered.hasSeen {
			if _, err := e.ordered.advance(e.ordered.maxSeen); err != nil {
				return err
			}
		}
	} else if owned.CaptureTime != nil {
		return fmt.Errorf("capture_time mode cannot change during an engine lifetime")
	}

	e.generationMu.Lock()
	defer e.generationMu.Unlock()
	e.mu.Lock()
	e.config = owned
	e.plan = compiledRulePlan(owned)
	e.generation++
	e.thresholdTrackers = make(map[string]*thresholdTracker)
	e.distinctTrackers = make(map[string]*distinctTracker)
	e.sequenceTrackers = make(map[string]*sequenceTracker)
	e.scopedCounts = nil
	e.scopedJoins = nil
	e.scopedEntries = 0
	e.grouped = nil
	e.dedupe = nil
	e.recentAlerts = make(map[string]int64)
	e.ruleCounters = make(map[string]*rateCounter)
	e.mu.Unlock()

	return nil
}

// Close closes the alert writer.
func (e *Engine) Close() error {
	_, finishErr := e.Finalize()
	if closer, ok := e.alertWriter.(interface{ Close() error }); ok {
		return errors.Join(finishErr, closer.Close())
	}
	return finishErr
}

// Finalize drains capture-time records before the owner publishes readiness.
// It is idempotent and leaves the alert writer open for coordinated teardown.
func (e *Engine) Finalize() (int, error) {
	n := 0
	if e.ordered != nil {
		var err error
		if n, err = e.ordered.Finish(); err != nil {
			return n, err
		}
	}
	written, err := e.flushHeld()
	return n + written, err
}

// CaptureTimeEnabled reports whether this engine owns a single scoped timeline.
func (e *Engine) CaptureTimeEnabled() bool { return e.ordered != nil }

// executeResponseActions executes all enabled response actions for a rule.
func (e *Engine) executeResponseActions(rule *Rule, record types.AuditRecord, alert *types.Alert) {
	for _, action := range rule.Actions {
		if !action.IsEnabled() {
			continue
		}

		// Without a firewall manager the alert's Response records the intent.
		if (action.Type == "iptables_block" || action.Type == "iptables_reject") && e.GetFirewallManager() == nil {
			continue
		}

		e.actionStats.mu.Lock()
		e.actionStats.ActionsExecuted++
		e.actionStats.mu.Unlock()

		err := e.executeResponseAction(action, record, alert)
		if err != nil {
			e.actionStats.mu.Lock()
			e.actionStats.ActionsFailed++
			e.actionStats.mu.Unlock()
			// Log error but continue with other actions
			fmt.Printf("[RULES] Response action %s failed for rule %s: %v\n",
				action.Type, rule.Name, err)
		} else {
			e.actionStats.mu.Lock()
			e.actionStats.ActionsSuccess++
			e.actionStats.mu.Unlock()
		}
	}
}

// executeResponseAction executes a single response action.
func (e *Engine) executeResponseAction(action *ResponseAction, record types.AuditRecord, alert *types.Alert) error {
	switch action.Type {
	case "iptables_block":
		return e.executeIPTablesBlock(action, record, alert)
	case "iptables_reject":
		return e.executeIPTablesReject(action, record, alert)
	case "iptables_rate_limit":
		return e.executeIPTablesRateLimit(action, record, alert)
	case "iptables_log":
		return e.executeIPTablesLog(action, record, alert)
	default:
		return fmt.Errorf("unknown response action type: %s", action.Type)
	}
}

// executeIPTablesBlock blocks an IP using iptables.
func (e *Engine) executeIPTablesBlock(action *ResponseAction, record types.AuditRecord, alert *types.Alert) error {
	// Get firewall manager with proper locking
	manager := e.GetFirewallManager()
	if manager == nil {
		return fmt.Errorf("firewall manager not configured")
	}

	target, ip := actionTarget(action, record)
	if ip == "" {
		return fmt.Errorf("could not determine IP to block from record")
	}
	duration := actionDuration(action)

	// Build block config
	blockConfig := &firewall.BlockConfig{
		Target:   target,
		Duration: duration,
		Action:   "DROP",
		RuleName: alert.RuleName,
		Reason:   fmt.Sprintf("%s - %s", alert.Description, alert.Severity),
	}

	err := manager.BlockIP(ip, blockConfig)
	if err != nil {
		return err
	}

	e.actionStats.mu.Lock()
	e.actionStats.IPsBlocked++
	e.actionStats.mu.Unlock()

	return nil
}

// actionTarget resolves the action's target (default source) and its IP.
func actionTarget(action *ResponseAction, record types.AuditRecord) (string, string) {
	target := "source"
	if t, ok := action.Config["target"].(string); ok {
		target = t
	}
	if target == "source" || target == "src" {
		return target, record.Src()
	}
	return target, record.Dst()
}

// actionDuration reads a duration string, or a YAML number of minutes; default 30m.
func actionDuration(action *ResponseAction) time.Duration {
	switch d := action.Config["duration"].(type) {
	case string:
		if parsed, err := time.ParseDuration(d); err == nil {
			return parsed
		}
	case int:
		return time.Duration(d) * time.Minute
	case float64:
		return time.Duration(d) * time.Minute
	}
	return 30 * time.Minute
}

// responseIntent describes the first enabled block or reject action.
func responseIntent(rule *Rule, record types.AuditRecord) *types.AlertResponse {
	for _, action := range rule.Actions {
		if !action.IsEnabled() || action.Type != "iptables_block" && action.Type != "iptables_reject" {
			continue
		}
		target, ip := actionTarget(action, record)
		side := "src"
		if target != "source" && target != "src" {
			side = "dst"
		}
		kind := "block"
		if action.Type == "iptables_reject" {
			kind = "reject"
		}
		return &types.AlertResponse{Kind: kind, Target: side, IP: ip, DurationSeconds: int64(actionDuration(action) / time.Second), Rule: rule.Name}
	}
	return nil
}

// executeIPTablesReject rejects traffic with an ICMP response.
func (e *Engine) executeIPTablesReject(action *ResponseAction, record types.AuditRecord, alert *types.Alert) error {
	// Get firewall manager with proper locking
	manager := e.GetFirewallManager()
	if manager == nil {
		return fmt.Errorf("firewall manager not configured")
	}

	target, ip := actionTarget(action, record)
	if ip == "" {
		return fmt.Errorf("could not determine IP to reject from record")
	}
	duration := actionDuration(action)

	blockConfig := &firewall.BlockConfig{
		Target:   target,
		Duration: duration,
		Action:   "REJECT",
		RuleName: alert.RuleName,
		Reason:   fmt.Sprintf("%s - %s", alert.Description, alert.Severity),
	}

	return manager.BlockIP(ip, blockConfig)
}

// ErrUnsupportedResponseAction identifies an action that installs no firewall rule.
var ErrUnsupportedResponseAction = errors.New("unsupported response action")

// No firewall rule is installed for these legacy action names.
func (e *Engine) executeIPTablesRateLimit(action *ResponseAction, record types.AuditRecord, alert *types.Alert) error {
	return fmt.Errorf("%w: iptables_rate_limit", ErrUnsupportedResponseAction)
}

func (e *Engine) executeIPTablesLog(action *ResponseAction, record types.AuditRecord, alert *types.Alert) error {
	return fmt.Errorf("%w: iptables_log", ErrUnsupportedResponseAction)
}

// GetActionStats returns response action statistics.
func (e *Engine) GetActionStats() map[string]uint64 {
	e.actionStats.mu.Lock()
	defer e.actionStats.mu.Unlock()

	return map[string]uint64{
		"actions_executed": e.actionStats.ActionsExecuted,
		"actions_success":  e.actionStats.ActionsSuccess,
		"actions_failed":   e.actionStats.ActionsFailed,
		"ips_blocked":      e.actionStats.IPsBlocked,
	}
}
