package rules

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

// count_suppressed holds a replay alert until its dedupe window closes and
// counts the matches the cooldown suppressed (N14r).
func TestCountSuppressedCountsRepeatsOnTheHeldAlert(t *testing.T) {
	rule := &Rule{Name: "repeat", Type: "HTTP", Expression: `Method != ""`, Severity: "high", Enabled: true, DedupeBy: []string{"SrcIP", "DstIP"}, DedupeWindow: 60, CountSuppressed: true}
	var alerts []*types.Alert
	r, err := NewAuditReplay(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(a *types.Alert) error { alerts = append(alerts, a); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	request := func(offset time.Duration, src string) int {
		n, err := r.Evaluate(&types.HTTP{Timestamp: at(offset), Method: "GET", SrcIP: src, DstIP: "192.0.2.80"})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	written := 0
	for i := range 3 {
		written += request(time.Duration(i)*time.Second, "10.0.0.1")
	}
	written += request(5*time.Second, "10.0.0.2")
	if written != 0 || len(alerts) != 0 {
		t.Fatal("a held alert was written before its window closed")
	}
	// The window re-arms: the first alert is written with its count.
	if written = request(100*time.Second, "10.0.0.1"); written != 1 || len(alerts) != 1 {
		t.Fatalf("re-armed key wrote %d alerts", written)
	}
	if a := alerts[0]; a.Count != 3 || a.FirstSeen != at(0) || a.LastSeen != at(2*time.Second) || a.Timestamp != at(0) {
		t.Fatalf("first alert %+v", a)
	}
	request(101*time.Second, "10.0.0.1")
	final, err := r.Finalize()
	if err != nil || final != 2 || len(alerts) != 3 {
		t.Fatalf("finalize wrote %d (%v), %d alerts", final, err, len(alerts))
	}
	if alerts[1].SrcIP != "10.0.0.2" || alerts[1].Count != 1 || alerts[2].SrcIP != "10.0.0.1" || alerts[2].Count != 2 {
		t.Fatalf("held alerts in raise order with their counts: %+v %+v", alerts[1], alerts[2])
	}

	// Inline (live) evaluation keeps writing at once and counts nothing.
	alerts = nil
	e, err := NewEngineFromConfig(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(a *types.Alert) error { alerts = append(alerts, a); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if _, err := e.Evaluate(&types.HTTP{Timestamp: at(time.Duration(i) * time.Second), Method: "GET", SrcIP: "10.0.0.1", DstIP: "192.0.2.80"}); err != nil {
			t.Fatal(err)
		}
	}
	if len(alerts) != 1 || alerts[0].Count != 0 {
		t.Fatalf("live alerts %+v", alerts)
	}
	bad := *rule
	bad.DedupeBy, bad.DedupeWindow = nil, 0
	if err := CompileRules(&Config{Rules: []*Rule{&bad}}); err == nil || !strings.Contains(err.Error(), "count_suppressed") {
		t.Fatalf("count_suppressed without dedupe_by compiled: %v", err)
	}
}

// The neris backconnect proxy sends ten requests over the connections it
// accepted; the one finding says so (N14r).
func TestBackconnectFindingCountsTheResponderRequests(t *testing.T) {
	rule := exampleRules(t, "showcase_findings.yml")["HTTP Request From TCP Responder"]
	var alerts []*types.Alert
	r, err := NewAuditReplay(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(a *types.Alert) error { alerts = append(alerts, a); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		feed(t, r, &types.HTTP{Timestamp: at(time.Duration(i) * time.Minute), Method: "GET", TCPRole: "responder", SrcIP: "212.117.171.138", SrcPort: 65500, DstIP: "147.32.84.165", URL: "/"})
	}
	if _, err := r.Finalize(); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Count != 10 || alerts[0].LastSeen-alerts[0].FirstSeen != int64(9*time.Minute) {
		t.Fatalf("backconnect alerts %+v", alerts)
	}
}

// A spam bot resolving many MX names alerts once per client and hour, with
// the names as examples, instead of once per name (neris: 132 alerts).
func TestDNSBeaconingAlertsOncePerClientWithItsNames(t *testing.T) {
	rule := exampleRules(t, "threshold_detections.yml")["DNS Beaconing Pattern"]
	var alerts []*types.Alert
	r, err := NewAuditReplay(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(a *types.Alert) error { alerts = append(alerts, a); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	beacon := func(start time.Duration, src string, names int) {
		for n := range names {
			for i := range 100 {
				feed(t, r, dnsMessage(at(start+time.Duration(n)*time.Second+time.Duration(i)*time.Millisecond), src, "8.8.8.8", fmt.Sprintf("mx%03d.example.org", n), 15, false))
			}
		}
	}
	beacon(0, "10.0.0.2", 70)
	beacon(time.Second, "10.0.0.3", 1)
	beacon(2*time.Hour, "10.0.0.2", 1)
	if _, err := r.Finalize(); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 3 {
		t.Fatalf("%d alerts, want one per client and hour", len(alerts))
	}
	first := alerts[0]
	var omitted map[string]int
	if first.SrcIP != "10.0.0.2" || first.Count != 7000 || len(first.Examples) != maxThresholdValues+1 || json.Unmarshal([]byte(first.Examples[maxThresholdValues]), &omitted) != nil || omitted["omittedGroups"] != 70-maxThresholdValues {
		t.Fatalf("first alert: count %d, %d examples", first.Count, len(first.Examples))
	}
	if first.Examples[0] != `{"Questions.Name":"mx000.example.org"}` || first.AggregateKey != `{"group":{"SrcIP":"10.0.0.2"},"rule":"DNS Beaconing Pattern"}` {
		t.Fatalf("examples %v, key %s", first.Examples[:2], first.AggregateKey)
	}
	if alerts[1].SrcIP != "10.0.0.3" || alerts[1].Count != 100 || alerts[2].SrcIP != "10.0.0.2" || len(alerts[2].Examples) != 1 {
		t.Fatalf("other alerts %+v %+v", alerts[1], alerts[2])
	}
}

// Technology inventory lists a product once per server address, not once per
// port of that server (N8s: IIS on 80, 8833 and 8855 gave three rows).
func TestInventoryListsAServerOncePerProduct(t *testing.T) {
	rule := exampleRules(t, "http_technology_fingerprinting.yml")["Microsoft IIS Detected"]
	n := 0
	r, err := NewAuditReplay(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(*types.Alert) error { n++; return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for i, port := range []int32{80, 8833, 8855, 80} {
		feed(t, r, &types.HTTP{Timestamp: at(time.Duration(i) * time.Second), Method: "GET", SrcIP: "10.0.0.5", SrcPort: 50000, DstIP: "220.170.89.153", DstPort: port, ResponseHeader: map[string]string{"Server": "Microsoft-IIS/6.0"}})
	}
	feed(t, r, &types.HTTP{Timestamp: at(time.Minute), Method: "GET", SrcIP: "10.0.0.5", DstIP: "220.170.89.154", DstPort: 80, ResponseHeader: map[string]string{"Server": "Microsoft-IIS/6.0"}})
	if n != 2 {
		t.Fatalf("two IIS servers produced %d inventory rows", n)
	}
}

// Every v0.16.23 snapshot names a shipped rule whose definition has since
// changed, so a saved copy of the old default migrates to the current one.
func TestLegacyV01623SnapshotsNameChangedRules(t *testing.T) {
	embedded, err := LoadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	snapshots := legacyDigestSets[1]
	if len(snapshots) == 0 {
		t.Fatal("no v0.16.23 snapshots")
	}
	for name, digest := range snapshots {
		current := embeddedRule(t, embedded, name)
		saved := current.SavedCopy()
		if now := legacyDigest(&saved); now == digest {
			t.Fatalf("%s: snapshot equals the current definition", name)
		}
	}
	// The v0.16.23 DNS beacon rule keyed its cooldown on the name.
	current := embeddedRule(t, embedded, "DNS Beaconing Pattern")
	old := current.SavedCopy()
	old.Description = "One host sends 100+ DNS queries for the same name (any letter case) to external resolvers within 600 seconds"
	old.DedupeBy, old.CountSuppressed = []string{"SrcIP", "Questions.Name"}, false
	if legacyDigest(&old) != snapshots[old.Name] {
		t.Fatal("DNS Beaconing Pattern snapshot does not match the v0.16.23 definition")
	}
	if got := migrateLegacyPredicate(current, &old); !got.CountSuppressed || len(got.DedupeBy) != 1 {
		t.Fatalf("saved v0.16.23 copy did not migrate: %+v", got)
	}
}
