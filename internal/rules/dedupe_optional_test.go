package rules

import (
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

// v0.17.0 grouped the HTTP anomaly rules by [SrcIP, DstIP, DstPort, Host], but an
// empty field disables dedupe_by, so HTTP/1.0 requests without a Host header (the
// usual case for scripts and malware) raised one alert per request again.
func TestDedupeOptionalGroupsRequestsWithoutHost(t *testing.T) {
	var alerts []*types.Alert
	rule := func(name string, optional []string) *Rule {
		return &Rule{Name: name, Type: "HTTP", Expression: `UserAgent == "" && Method != ""`, Severity: "low", Enabled: true,
			DedupeBy: []string{"SrcIP", "DstIP", "DstPort", "Host"}, DedupeWindow: 3600, DedupeOptional: optional}
	}
	config := &Config{Rules: []*Rule{rule("strict", nil), rule("optional", []string{"Host"})}}
	replay, err := NewAuditReplay(config, alertWriterFunc(func(a *types.Alert) error { alerts = append(alerts, a); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	base := int64(1_765_000_000) * int64(time.Second)
	for i := range 20 {
		for _, host := range []string{"", "www.example.com"} {
			if _, err := replay.Evaluate(&types.HTTP{Timestamp: base + int64(i)*int64(2*time.Second), Method: "GET", Proto: "HTTP/1.0",
				Host: host, SrcIP: "10.30.0.5", DstIP: "10.30.0.80", SrcPort: int32(41000 + i), DstPort: 80}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := replay.Finalize(); err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, a := range alerts {
		count[a.RuleName]++
	}
	if count["strict"] != 21 {
		t.Fatalf("strict alerts %d, want 20 Host-less + 1 grouped", count["strict"])
	}
	if count["optional"] != 2 {
		t.Fatalf("optional alerts %d, want one per (client, server, port, Host) including the empty Host", count["optional"])
	}
}

func TestDedupeOptionalIsValidated(t *testing.T) {
	for _, r := range []*Rule{
		{Name: "notinkey", Type: "HTTP", Expression: `Method != ""`, Severity: "low", Enabled: true, DedupeBy: []string{"SrcIP"}, DedupeOptional: []string{"Host"}},
		{Name: "allopt", Type: "HTTP", Expression: `Method != ""`, Severity: "low", Enabled: true, DedupeBy: []string{"Host"}, DedupeOptional: []string{"Host"}},
	} {
		if _, err := NewAuditReplay(&Config{Rules: []*Rule{r}}, alertWriterFunc(func(*types.Alert) error { return nil })); err == nil {
			t.Fatalf("rule %s: want a validation error", r.Name)
		}
	}
}

func TestStockHTTPAnomalyRulesGroupWithoutHost(t *testing.T) {
	config, err := LoadRulesFromDirectory("examples")
	if err != nil {
		t.Skipf("examples: %v", err)
	}
	want := map[string]bool{"Empty User Agent Detected": false, "Suspiciously Short User Agent": false, "Old HTTP Version": false}
	for _, r := range config.Rules {
		if _, ok := want[r.Name]; ok {
			for _, f := range r.DedupeOptional {
				if f == "Host" {
					want[r.Name] = true
				}
			}
		}
	}
	for name, ok := range want {
		if !ok {
			t.Errorf("%s: dedupe_optional does not list Host", name)
		}
	}
}
