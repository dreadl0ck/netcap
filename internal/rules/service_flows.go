package rules

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
)

const packetServiceGate = " && ACK && PayloadSize > 0"
const flowServiceGate = ` && TransportProto == "TCP" && (TCPInitiatorObserved || CounterSemantics == "") && (Established || (PacketsClientToServer > 0 && PacketsServerToClient > 0 && (AppPayloadSize64 > 0 || AppPayloadSize > 0)))`
const initiatedServiceGate = "TCPInitiatorObserved && Established && "

var (
	packetServiceKey = []string{"SrcIP", "DstIP", "DstPort"}
	flowServiceKey   = []string{"SrcIP", "SrcPort", "DstIP", "DstPort", "TimestampFirst"}
	servicePort      = regexp.MustCompile(`\bDstPort\b`)
	flowPort         = regexp.MustCompile(`\bParsePort\(DstPort\)`)
)

func (c *Config) useServiceFlows() {
	if !c.ConnectionPortGates {
		return
	}
	for _, r := range c.Rules {
		if r == nil || !slices.Equal(r.DedupeBy, packetServiceKey) {
			continue
		}
		if r.Type == "Connection" && strings.HasPrefix(r.Expression, initiatedServiceGate) {
			r.DedupeBy = slices.Clone(flowServiceKey)
		} else if predicate, ok := strings.CutSuffix(r.Expression, packetServiceGate); r.Type == "TCP" && ok && servicePort.MatchString(predicate) {
			r.Type = "Connection"
			r.Expression = servicePort.ReplaceAllString(predicate, "ParsePort(DstPort)") + flowServiceGate
			// A dedupe_window keeps the client/server pair key: one alert per pair
			// and window instead of one per connection (FTP brute force, E7).
			if r.DedupeWindow == 0 {
				r.DedupeBy = slices.Clone(flowServiceKey)
			}
		}
	}
}

// isWindowedServiceRule reports a converted packet service rule that kept its
// client/server pair key because it has a dedupe_window.
func isWindowedServiceRule(r *Rule) bool {
	return r.Type == "Connection" && r.DedupeWindow > 0 && slices.Equal(r.DedupeBy, packetServiceKey) && strings.HasSuffix(r.Expression, flowServiceGate)
}

func isSavedPacketServiceRule(base, saved *Rule) bool {
	windowed := isWindowedServiceRule(base)
	if base.Type != "Connection" || !slices.Equal(base.DedupeBy, flowServiceKey) && !windowed {
		return false
	}
	old := *base
	old.DedupeBy = packetServiceKey
	if windowed {
		// Saved packet-form copies predate the window and held alerts.
		old.DedupeWindow, old.CountSuppressed = 0, false
	}
	if saved.Type == "Connection" && strings.HasPrefix(base.Expression, initiatedServiceGate) {
		return bytes.Equal(legacyComparable(&old), legacyComparable(saved))
	}
	predicate, ok := strings.CutSuffix(base.Expression, flowServiceGate)
	if !ok || saved.Type != "TCP" {
		return false
	}
	old.Type, old.Expression = "TCP", flowPort.ReplaceAllString(predicate, "DstPort")+packetServiceGate
	return bytes.Equal(legacyComparable(&old), legacyComparable(saved))
}
