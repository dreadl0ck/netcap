package rules

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

func TestTrackedHostRules(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "netcap-tracked.txt"), []byte("# tracked\n192.0.2.7\n2001:db8::7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NC_IOC_DIR", dir)
	config, err := LoadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	tracked := &Config{}
	for _, rule := range config.Rules {
		if slices.Contains(rule.Tags, "tracked-host") {
			if !rule.Enabled || rule.Severity != "info" || len(rule.DedupeBy) == 0 {
				t.Fatalf("%s: enabled=%t severity=%s dedupe=%v", rule.Name, rule.Enabled, rule.Severity, rule.DedupeBy)
			}
			tracked.Rules = append(tracked.Rules, rule)
		}
	}
	if len(tracked.Rules) != 6 {
		t.Fatalf("%d tracked-host rules, want 6", len(tracked.Rules))
	}
	writer := &MockAlertWriter{}
	engine, err := NewEngineFromConfig(tracked, writer)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range []types.AuditRecord{
		&types.DNS{Timestamp: 1, SrcIP: "192.0.2.1", DstIP: "192.0.2.7", SrcPort: 5000, DstPort: 53},
		&types.DNS{Timestamp: 2, SrcIP: "192.0.2.1", DstIP: "192.0.2.7", SrcPort: 5001, DstPort: 53},
		&types.UDP{Timestamp: 3, SrcIP: "2001:db8::7", DstIP: "2001:db8::1", SrcPort: 1, DstPort: 2},
		&types.TCP{Timestamp: 4, SrcIP: "192.0.2.1", DstIP: "192.0.2.8", SrcPort: 1, DstPort: 2},
	} {
		if _, err := engine.Evaluate(record); err != nil {
			t.Fatal(err)
		}
	}
	if len(writer.alerts) != 2 || writer.alerts[0].DstPort != "53" || writer.alerts[1].Protocol != "UDP" || !slices.Contains(writer.alerts[0].Tags, "tracked-host") {
		t.Fatalf("alerts: %+v", writer.alerts)
	}
}
