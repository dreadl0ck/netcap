package rules

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

// Session-gated port rules fired once per data segment; the default dedup is
// per source and destination for five minutes of record time, so a long SMB
// session re-alerted every five minutes. dedupe_by alerts once per key.
func TestDedupeByAlertsOncePerKey(t *testing.T) {
	var alerts []*types.Alert
	config := &Config{Rules: []*Rule{
		{Name: "smb", Type: "TCP", Expression: "DstPort == 445 && ACK && PayloadSize > 0", Severity: "info", Enabled: true, DedupeBy: []string{"SrcIP", "DstIP", "DstPort"}},
		{Name: "windowed", Type: "TCP", Expression: "DstPort == 22 && ACK", Severity: "info", Enabled: true, DedupeBy: []string{"CommunityID"}, DedupeWindow: 60},
	}}
	replay, err := NewAuditReplay(config, alertWriterFunc(func(a *types.Alert) error { alerts = append(alerts, a); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	base := int64(1_700_000_000) * int64(time.Second)
	feed := func(at time.Duration, src, dst string, port int32, community string) {
		t.Helper()
		if _, err := replay.Evaluate(&types.TCP{Timestamp: base + int64(at), SrcIP: src, DstIP: dst, DstPort: port, ACK: true, PayloadSize: 100, CommunityID: community}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3000 {
		feed(time.Duration(i)*time.Second, "10.0.0.2", "10.0.0.10", 445, "")
	}
	feed(time.Hour, "10.0.0.3", "10.0.0.10", 445, "")
	count := func(rule string) (n int) {
		for _, a := range alerts {
			if a.RuleName == rule {
				n++
			}
		}
		return n
	}
	if count("smb") != 2 {
		t.Fatalf("smb alerts %d, want one per client", count("smb"))
	}
	feed(0, "10.0.0.2", "10.0.0.20", 22, "1:a")
	feed(30*time.Second, "10.0.0.2", "10.0.0.20", 22, "1:a")
	feed(90*time.Second, "10.0.0.2", "10.0.0.20", 22, "1:a")
	feed(91*time.Second, "10.0.0.2", "10.0.0.20", 22, "")
	if count("windowed") != 3 {
		t.Fatalf("windowed alerts %d: one per window, and records without the key are not deduplicated", count("windowed"))
	}
}

func TestDedupeByIsValidatedAndBounded(t *testing.T) {
	for _, rule := range []*Rule{
		{Name: "a", Type: "TCP", Expression: "SYN", Severity: "low", Enabled: true, DedupeBy: []string{"Nope"}},
		{Name: "b", Type: "TCP", Expression: "SYN", Severity: "low", Enabled: true, DedupeBy: []string{"SrcIP"}, Threshold: 5},
		{Name: "c", Type: "TCP", Expression: "SYN", Severity: "low", Enabled: true, DedupeWindow: 30},
	} {
		if err := CompileRules(&Config{Rules: []*Rule{rule}}); err == nil || !strings.Contains(err.Error(), "dedupe") {
			t.Errorf("%s compiled: %v", rule.Name, err)
		}
	}
	replay, err := NewAuditReplay(&Config{Rules: []*Rule{{Name: "r", Type: "TCP", Expression: "SYN", Severity: "low", Enabled: true, DedupeBy: []string{"DstIP"}}}}, alertWriterFunc(func(*types.Alert) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxDedupeKeys + 50 {
		if _, err := replay.Evaluate(&types.TCP{Timestamp: int64(i + 1), DstIP: fmt.Sprint(i), SYN: true}); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(replay.engine.dedupe["r"].seen); n > maxDedupeKeys {
		t.Fatalf("dedupe state %d keys", n)
	}
}

func TestScannerCooldownKeepsIndependentTargetsAndRearms(t *testing.T) {
	rule := exampleRules(t, "web_attacks.yml")["HTTP 404 Scanning"]
	var alerts []*types.Alert
	r, err := NewAuditReplay(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(a *types.Alert) error {
		alerts = append(alerts, a)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	send := func(timestamp time.Duration, dst string, n int) {
		t.Helper()
		for i := range n {
			feed(t, r, &types.HTTP{Timestamp: at(timestamp + time.Duration(i)*time.Millisecond), Method: "GET", SrcIP: "10.0.0.1", DstIP: dst, StatusCode: 404})
		}
	}
	send(time.Second, "10.0.0.2", 99)
	send(2*time.Second, "10.0.0.3", 99)
	if len(alerts) != 0 {
		t.Fatal("combined requests to different servers reached a threshold")
	}
	send(3*time.Second, "10.0.0.2", 401)
	send(4*time.Second, "10.0.0.3", 1)
	send(5*time.Minute+4*time.Second, "10.0.0.2", 100)
	if len(alerts) != 3 || alerts[0].DstIP != "10.0.0.2" || alerts[1].DstIP != "10.0.0.3" || alerts[2].DstIP != "10.0.0.2" {
		t.Fatalf("expected one alert per target per cooldown, got %v", alerts)
	}
}

// A web scanner keeps sending traversal URLs long after the first alert, and the
// threshold counter restarts after every hit, so each further 20 requests alerted again.
func TestDirectoryTraversalAlertsOncePerClientPerCooldown(t *testing.T) {
	rule := exampleRules(t, "threshold_detections.yml")["Directory Traversal Attack Pattern"]
	var alerts []*types.Alert
	r, err := NewAuditReplay(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(a *types.Alert) error {
		alerts = append(alerts, a)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	send := func(offset time.Duration, src, url string, n int) {
		t.Helper()
		for i := range n {
			feed(t, r, &types.HTTP{Timestamp: at(offset + time.Duration(i)*time.Millisecond), Method: "GET", SrcIP: src, DstIP: "10.0.0.80", URL: url})
		}
	}
	const traversal = "/files/../../etc/passwd"
	send(time.Second, "10.0.0.1", traversal, 19)
	send(2*time.Second, "10.0.0.1", "/index.html", 500)
	if len(alerts) != 0 {
		t.Fatalf("%d alerts below the threshold", len(alerts))
	}
	send(3*time.Second, "10.0.0.1", traversal, 1)
	send(4*time.Second, "10.0.0.1", traversal, 400)
	if len(alerts) != 1 || alerts[0].SrcIP != "10.0.0.1" {
		t.Fatalf("a scan alerted %d times inside the cooldown", len(alerts))
	}
	send(5*time.Second, "10.0.0.9", traversal, 20)
	// The cooldown matches the per-request rule's 30 minutes (N15c).
	send(6*time.Minute, "10.0.0.1", traversal, 20)
	if len(alerts) != 2 {
		t.Fatalf("a scan alerted again after 6 minutes: %v", alerts)
	}
	send(31*time.Minute, "10.0.0.1", traversal, 20)
	if len(alerts) != 3 || alerts[1].SrcIP != "10.0.0.9" || alerts[2].SrcIP != "10.0.0.1" {
		t.Fatalf("want one alert per client and cooldown, got %d: %v", len(alerts), alerts)
	}
}

func TestInfoRulesAreInventoryUnlessTheySayOtherwise(t *testing.T) {
	record := &types.TCP{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SYN: true}
	for _, tc := range []struct {
		rule      Rule
		inventory bool
	}{
		{Rule{Name: "a", Type: "TCP", Expression: "SYN", Severity: "info", Enabled: true}, true},
		{Rule{Name: "b", Type: "TCP", Expression: "SYN", Severity: "low", Enabled: true}, false},
		{Rule{Name: "c", Type: "TCP", Expression: "SYN", Severity: "info", Kind: KindFinding, Enabled: true}, false},
		{Rule{Name: "d", Type: "TCP", Expression: "SYN", Severity: "high", Kind: KindInventory, Enabled: true}, true},
	} {
		rule := tc.rule
		if err := CompileRules(&Config{Rules: []*Rule{&rule}}); err != nil {
			t.Fatal(err)
		}
		alert, err := createRuleAlert(&rule, record, "", false)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(alert.Tags, InventoryTag); got != tc.inventory {
			t.Errorf("%s: inventory %v", rule.Name, got)
		}
	}
	if err := CompileRules(&Config{Rules: []*Rule{{Name: "e", Type: "TCP", Expression: "SYN", Severity: "low", Kind: "noise", Enabled: true}}}); err == nil {
		t.Fatal("unknown kind compiled")
	}
}
