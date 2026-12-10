package networkdetect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/dreadl0ck/netcap/types"
)

const maxAggregateExamples = 8

type aggregate struct {
	alert                *types.Alert
	staleProbeCandidates uint64
}

func (g *aggregator) expiry(a *types.Alert) (int64, int64, string) {
	switch a.RuleName {
	case "c2.beacon":
		return a.LastSeen, g.beaconIdleNS, "beacon-idle"
	case "smtp.fanout", "network.scan":
		return a.LastSeen, g.windowNS, "idle"
	case "policy.cleartext-service":
		return 0, 0, "" // Inventory expires at checkpoint, capacity or EOF.
	default:
		return a.FirstSeen, g.windowNS, "window"
	}
}

// Windows are [first match, first match + dedupNS). Live checkpoints emit
// partial windows without advancing capture time. Capacity flushes preserve every match.
type aggregator struct {
	beaconIdleNS int64
	beaconSweep  int64
	windowNS     int64
	maxKeys      int
	pending      map[string]*aggregate
	matches      uint64
	capacity     uint64
	oldest       int64
	oldestKnown  bool
}

func newAggregator(c Config) *aggregator {
	return &aggregator{windowNS: c.DedupNS, beaconIdleNS: max(c.BeaconWindowNS, c.DedupNS), maxKeys: c.MaxKeys, pending: make(map[string]*aggregate)}
}

func stableKey(parts ...any) string {
	data, _ := json.Marshal(parts)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func boundedText(s string, limit int) string {
	if len(s) > limit {
		s = s[:limit]
	}
	return strings.Clone(s)
}

// Examples retain bounded structured context, never application payloads.
func alertExample(a *types.Alert) (string, bool) {
	var evidence Evidence
	_ = json.Unmarshal([]byte(a.MatchedRecord), &evidence)
	samples := evidence.Samples
	if len(samples) > maxAggregateExamples {
		samples = samples[:maxAggregateExamples]
	}
	bounded := make([]string, 0, len(samples))
	for _, s := range samples {
		bounded = append(bounded, boundedText(s, 128))
	}
	data, _ := json.Marshal(struct {
		At          int64    `json:"at"`
		SrcIP       string   `json:"srcIP"`
		SrcPort     string   `json:"srcPort"`
		DstIP       string   `json:"dstIP"`
		DstPort     string   `json:"dstPort"`
		Domain      string   `json:"domain,omitempty"`
		CommunityID string   `json:"communityID,omitempty"`
		Observed    uint64   `json:"observed"`
		FirstSeen   int64    `json:"firstSeen"`
		Samples     []string `json:"samples"`
	}{a.Timestamp, a.SrcIP, a.SrcPort, a.DstIP, a.DstPort, a.Domain, a.CommunityID, evidence.Observed, evidence.FirstSeen, bounded})
	return string(data), a.Name == "tcp.overlap-conflict" && slices.Contains(evidence.Samples, staleProbeSample)
}

func (g *aggregator) add(key string, a *types.Alert) []*types.Alert {
	g.matches++
	var out []*types.Alert
	entry := g.pending[key]
	if entry == nil {
		if len(g.pending) >= g.maxKeys {
			var oldest *types.Alert
			var oldestKey string
			for key, entry := range g.pending {
				if oldest == nil || entry.alert.FirstSeen < oldest.FirstSeen || entry.alert.FirstSeen == oldest.FirstSeen && key < oldestKey {
					oldest, oldestKey = entry.alert, key
				}
			}
			out = append(out, g.take(oldestKey, "capacity"))
			g.capacity++
		}
		a.AggregateKey, a.FirstSeen, a.LastSeen = key, a.Timestamp, a.Timestamp
		a.TimestampBasis = "capture-time"
		entry = &aggregate{alert: a}
		g.pending[key] = entry
		if _, _, mode := g.expiry(a); mode == "window" && g.oldestKnown && a.FirstSeen < g.oldest {
			g.oldest, g.oldestKnown = a.FirstSeen, true
		}
	}
	example, staleProbe := alertExample(a)
	if staleProbe {
		entry.staleProbeCandidates++
	}
	row := entry.alert
	row.Count++
	row.LastSeen = a.Timestamp
	if len(row.Examples) < maxAggregateExamples {
		row.Examples = append(row.Examples, example)
	} else {
		row.Examples[maxAggregateExamples-1] = example
	}
	if g.windowNS == 0 {
		out = append(out, g.take(key, "immediate"))
	}
	return out
}

func (g *aggregator) orderedKeys() []string {
	keys := make([]string, 0, len(g.pending))
	for k := range g.pending {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := g.pending[keys[i]].alert, g.pending[keys[j]].alert
		if a.FirstSeen != b.FirstSeen {
			return a.FirstSeen < b.FirstSeen
		}
		return keys[i] < keys[j]
	})
	return keys
}

func (g *aggregator) take(key, reason string) *types.Alert {
	entry := g.pending[key]
	a := entry.alert
	delete(g.pending, key)
	g.oldestKnown = false
	a.Notes = fmt.Sprintf("aggregation=capture-time; windowNS=%d; flush=%s; Count=matching detector observations; MatchedRecord=first match; Examples=first seven plus latest", g.windowNS, reason)
	if entry.staleProbeCandidates > 0 {
		a.Notes += fmt.Sprintf("; possibleStaleProbeCandidates=%d (intent and acceptance unknown)", entry.staleProbeCandidates)
	}
	return a
}

func aggregateWindowElapsed(at, start, window int64) bool {
	return at >= start && uint64(at)-uint64(start) >= uint64(window)
}

func (g *aggregator) advance(at int64) []*types.Alert {
	var out []*types.Alert
	if g.beaconSweep == 0 || aggregateWindowElapsed(at, g.beaconSweep, 1e9) {
		g.beaconSweep = at
		var expired []string
		for key, entry := range g.pending {
			start, window, mode := g.expiry(entry.alert)
			if (mode == "idle" || mode == "beacon-idle") && aggregateWindowElapsed(at, start, window) {
				expired = append(expired, key)
			}
		}
		sort.Strings(expired)
		for _, key := range expired {
			_, _, mode := g.expiry(g.pending[key].alert)
			out = append(out, g.take(key, mode))
		}
	}
	if !g.oldestKnown {
		g.oldest, g.oldestKnown = math.MaxInt64, true
		for _, entry := range g.pending {
			if _, _, mode := g.expiry(entry.alert); mode != "window" {
				continue
			}
			if !g.oldestKnown || entry.alert.FirstSeen < g.oldest {
				g.oldest, g.oldestKnown = entry.alert.FirstSeen, true
			}
		}
	}
	if !g.oldestKnown || !aggregateWindowElapsed(at, g.oldest, g.windowNS) {
		return out
	}
	for _, k := range g.orderedKeys() {
		if _, _, mode := g.expiry(g.pending[k].alert); mode != "window" {
			continue
		}
		if aggregateWindowElapsed(at, g.pending[k].alert.FirstSeen, g.windowNS) {
			out = append(out, g.take(k, "window"))
		}
	}
	return out
}

func (g *aggregator) flush() []*types.Alert {
	return g.checkpoint("eof")
}

func (g *aggregator) checkpoint(reason string) []*types.Alert {
	var out []*types.Alert
	for _, k := range g.orderedKeys() {
		out = append(out, g.take(k, reason))
	}
	return out
}
