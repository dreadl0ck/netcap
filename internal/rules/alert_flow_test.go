package rules

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

func engineFromYAML(t *testing.T, yaml string) (*Engine, *MockAlertWriter) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	writer := &MockAlertWriter{}
	engine, err := NewEngine(path, writer)
	if err != nil {
		t.Fatal(err)
	}
	return engine, writer
}

func TestRuleAlertCarriesFlowFields(t *testing.T) {
	engine, writer := engineFromYAML(t, `rules:
  - name: DNS query
    type: DNS
    expression: DstPort == 53
    severity: info
    enabled: true
  - name: Flow
    type: Connection
    expression: DstPort == "443"
    severity: low
    enabled: true
  - name: Packet
    type: IPv4
    expression: SrcIP == "192.0.2.9"
    severity: low
    enabled: true
`)
	records := []types.AuditRecord{
		&types.DNS{Timestamp: 1, SrcIP: "192.0.2.1", DstIP: "192.0.2.53", SrcPort: 5353, DstPort: 53, CommunityID: "1:dns"},
		&types.Connection{TimestampFirst: 2, SrcIP: "192.0.2.1", DstIP: "192.0.2.2", SrcPort: "40000", DstPort: "443", TransportProto: "TCP", CommunityID: "1:conn"},
		&types.IPv4{Timestamp: 3, SrcIP: "192.0.2.9", DstIP: "192.0.2.10", ProtocolName: "ICMP"},
	}
	for _, record := range records {
		if n, err := engine.Evaluate(record); err != nil || n != 1 {
			t.Fatalf("evaluate %T: %d %v", record, n, err)
		}
	}
	want := []struct{ src, dst, proto, cid string }{{"5353", "53", "DNS", "1:dns"}, {"40000", "443", "TCP", "1:conn"}, {"", "", "ICMP", ""}}
	for i, alert := range writer.alerts {
		if alert.SrcPort != want[i].src || alert.DstPort != want[i].dst || alert.Protocol != want[i].proto || alert.CommunityID != want[i].cid {
			t.Fatalf("alert %d: %+v", i, alert)
		}
	}
}

// Credential alerts take their ports from the Secret's Flow, which is the
// record's only endpoint field (N2b).
func TestCredentialAlertsCarryFlowPorts(t *testing.T) {
	pack := exampleRules(t, "secret_security.yml")
	for _, c := range []struct{ flow, src, dst string }{
		{"147.32.84.165:1337->64.12.175.136:587", "1337", "587"},
		{"[2001:db8::1]:45000->[2001:db8::10]:587", "45000", "587"},
		{"2001:db8::1:45000->2001:db8::10:587", "45000", "587"},
		{"no flow", "", ""},
	} {
		var alerts []*types.Alert
		r, err := NewAuditReplay(&Config{Rules: []*Rule{pack["Cleartext Password Captured"]}}, alertWriterFunc(func(a *types.Alert) error { alerts = append(alerts, a); return nil }))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Evaluate(&types.Secret{Timestamp: 1, Flow: c.flow, Service: "SMTP Auth Login", User: "u", Password: "p"}); err != nil {
			t.Fatal(err)
		}
		if c.src == "" {
			if len(alerts) > 0 && (alerts[0].SrcPort != "" || alerts[0].DstPort != "") {
				t.Fatalf("%s: ports %q %q", c.flow, alerts[0].SrcPort, alerts[0].DstPort)
			}
			continue
		}
		if len(alerts) != 1 || alerts[0].SrcPort != c.src || alerts[0].DstPort != c.dst {
			t.Fatalf("%s: %+v", c.flow, alerts)
		}
	}
}

func TestBlockActionWithoutFirewallRecordsResponse(t *testing.T) {
	engine, writer := engineFromYAML(t, `rules:
  - name: Block SSH
    type: TCP
    expression: DstPort == 22
    severity: high
    enabled: true
    actions:
      - type: iptables_reject
        config:
          target: dst
          duration: 90s
`)
	if n, err := engine.Evaluate(&types.TCP{Timestamp: 1, SrcIP: "192.0.2.1", DstIP: "192.0.2.22", SrcPort: 1000, DstPort: 22}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	got := writer.alerts[0].Response
	if got == nil || got.Kind != "reject" || got.Target != "dst" || got.IP != "192.0.2.22" || got.DurationSeconds != 90 || got.Rule != "Block SSH" {
		t.Fatalf("response %+v", got)
	}
	if stats := engine.GetActionStats(); stats["actions_failed"] != 0 || stats["actions_executed"] != 0 {
		t.Fatalf("an unconfigured firewall counted as a failed action: %v", stats)
	}
}
