package rules

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

func TestRepeatedHTTPFindingsKeepHostsAndTimeSpans(t *testing.T) {
	pack := exampleRules(t, "web_attacks.yml")
	for name, ua := range map[string]string{"Old HTTP Version": "fixture-browser", "Empty User Agent Detected": "", "Suspiciously Short User Agent": "short"} {
		t.Run(name, func(t *testing.T) {
			var alerts []*types.Alert
			r, err := NewAuditReplay(&Config{Rules: []*Rule{pack[name]}}, alertWriterFunc(func(a *types.Alert) error {
				alerts = append(alerts, a)
				return nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			for i, minute := range []int{0, 10, 11, 61} {
				host := "one.example"
				if i == 2 {
					host = "two.example"
				}
				if _, err := r.Evaluate(&types.HTTP{Timestamp: at(time.Duration(minute) * time.Minute), SrcIP: "192.0.2.1", DstIP: "192.0.2.2", DstPort: 80, Host: host, Proto: "HTTP/1.0", Method: "GET", UserAgent: ua}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := r.Finalize(); err != nil {
				t.Fatal(err)
			}
			if len(alerts) != 3 || !slices.ContainsFunc(alerts, func(a *types.Alert) bool {
				return a.Count == 2 && a.FirstSeen == at(0) && a.LastSeen == at(10*time.Minute)
			}) {
				t.Fatalf("expected one repeated pair, a separate host and a new window: %v", alerts)
			}
		})
	}
}

func TestShowcaseCredentialGroupingAndPrivacy(t *testing.T) {
	pack := exampleRules(t, "secret_security.yml")
	var alerts []*types.Alert
	r, err := NewAuditReplay(&Config{Rules: []*Rule{pack["Cleartext Password Captured"], pack["Cleartext Logins For Many Accounts"]}}, alertWriterFunc(func(a *types.Alert) error { alerts = append(alerts, a); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 63 {
		record := &types.Secret{Timestamp: at(time.Duration(i) * time.Second), Flow: fmt.Sprintf("[2001:db8::1]:45000->[2001:db8::%d]:587", i%5+10), Service: "SMTP Auth Login", User: fmt.Sprintf("private-account-%d", i), Password: "sensitive-password"}
		if _, err := r.Evaluate(record); err != nil {
			t.Fatal(err)
		}
	}
	counts := map[string]int{}
	for _, a := range alerts {
		counts[a.Name]++
		wire, _ := json.Marshal(a)
		if strings.Contains(string(wire), "private-account") || strings.Contains(string(wire), "sensitive-password") {
			t.Fatal("credential leaked into public alert")
		}
	}
	if counts["Cleartext Password Captured"] != 5 || counts["Cleartext Logins For Many Accounts"] != 1 {
		t.Fatal(counts)
	}
}

func TestShowcaseHTTPInventoryUsesActualServer(t *testing.T) {
	rule := exampleRules(t, "http_technology_fingerprinting.yml")["Nginx Server Detected"]
	n := 0
	r, err := NewAuditReplay(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(*types.Alert) error { n++; return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 30 {
		record := &types.HTTP{Timestamp: at(time.Duration(i) * 10 * time.Minute), Method: "GET", SrcIP: fmt.Sprintf("10.0.0.%d", i+1), SrcPort: 40000, DstIP: "93.184.216.34", DstPort: 8080, ResponseHeader: map[string]string{"Server": "nginx"}}
		if i%2 == 0 {
			record.Method = ""
			record.SrcIP, record.DstIP = record.DstIP, record.SrcIP
			record.SrcPort, record.DstPort = record.DstPort, record.SrcPort
		}
		if _, err := r.Evaluate(record); err != nil {
			t.Fatal(err)
		}
	}
	if n != 1 {
		t.Fatalf("one server produced %d inventory rows", n)
	}
}

func TestShowcaseHancitorAndLureControls(t *testing.T) {
	pack := exampleRules(t, "showcase_findings.yml")
	checkin := &types.HTTP{Timestamp: at(time.Second), Method: "POST", SrcIP: "10.0.0.2", DstIP: "93.184.216.34", URL: "/ls5/forum.php", Parameters: map[string]string{"GUID": "12345678901234567890", "BUILD": "fixture", "INFO": "fixture", "IP": "10.0.0.2", "TYPE": "1", "WIN": "6.1(x64)"}}
	if !matches(t, pack["Host-Profile Form Check-In"], checkin) {
		t.Fatal("missed check-in")
	}
	checkin.Parameters["GUID"] = "ordinary-form"
	if matches(t, pack["Host-Profile Form Check-In"], checkin) {
		t.Fatal("ordinary form triggered")
	}
	checkin.Parameters["GUID"] = "12345678901234567890"
	r, err := NewAuditReplay(&Config{Rules: []*Rule{pack["Binary Fetch After Form Check-In"]}}, alertWriterFunc(func(*types.Alert) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	fetch := &types.HTTP{Timestamp: at(2 * time.Second), Method: "GET", SrcIP: "10.0.0.2", DstIP: "93.184.216.35", URL: "/templates/example/article/a1", StatusCode: 200, ResContentLength: 46726, ResContentTypeDetected: "application/octet-stream"}
	if n, err := r.Evaluate(fetch); err != nil || n != 0 {
		t.Fatalf("fetch without predecessor: %d %v", n, err)
	}
	if _, err := r.Evaluate(checkin); err != nil {
		t.Fatal(err)
	}
	fetch.SrcIP = "10.0.0.3"
	if n, _ := r.Evaluate(fetch); n != 0 {
		t.Fatal("cross-client correlation")
	}
	fetch.SrcIP = "10.0.0.2"
	if n, err := r.Evaluate(fetch); err != nil || n != 1 {
		t.Fatalf("missed correlated fetch: %d %v", n, err)
	}
	lure := &types.HTTP{Method: "GET", DstIP: "93.184.216.34", URL: "/api/getn.php?id=fixture", Parameters: map[string]string{"id": base64.StdEncoding.EncodeToString([]byte("fixture@example.org"))}}
	if !matches(t, pack["Encoded Email In Document Link"], lure) {
		t.Fatal("missed alternate lure parameter")
	}
	lure.Parameters["id"] = base64.StdEncoding.EncodeToString([]byte("not-an-email"))
	if matches(t, pack["Encoded Email In Document Link"], lure) {
		t.Fatal("arbitrary base64 triggered")
	}
}

func TestShowcaseRoleAndLegacyOSControls(t *testing.T) {
	rule := exampleRules(t, "showcase_findings.yml")["HTTP Request From TCP Responder"]
	for _, role := range []string{"", "initiator", "responder"} {
		if got := matches(t, rule, &types.HTTP{Method: "GET", TCPRole: role}); got != (role == "responder") {
			t.Fatalf("role %q: %v", role, got)
		}
	}
	os := exampleRules(t, "asset_discovery.yml")["Legacy Windows OS Detected"]
	if matches(t, os, &types.DeviceProfile{OS: "MSFT 5.0"}) || !matches(t, os, &types.DeviceProfile{OS: "Windows 7"}) {
		t.Fatal("DHCP vendor class mistaken for Windows version")
	}
	// Observed releases are named by osrelease.Release.Label.
	for label, legacy := range map[string]bool{
		"Windows 2000 (NT 5.0; NetBIOS browser announcement)":       true,
		"Windows XP (NT 5.1.2600; CryptoAPI user agent)":            true,
		"Windows XP x64 / Server 2003 (NT 5.2.3790; SMB1 NativeOS)": true,
		"Windows Vista / Server 2008 (NT 6.0.6002; NTLM CHALLENGE)": true,
		"Windows 7 / Server 2008 R2 (NT 6.1.7601; SMB1 NativeOS)":   true,
		"Windows 8 / Server 2012 (NT 6.2.9200; NTLM CHALLENGE)":     false,
		"Windows 8.1 / Server 2012 R2 (NT 6.3.9600; SMB1 NativeOS)": false,
		"Windows 10 or later (NT 10.0.19041; NTLM AUTHENTICATE)":    false,
		"Microsoft-Windows/10.0 UPnP/1.0 UPnP-Device-Host/1.0":      false,
	} {
		if matches(t, os, &types.DeviceProfile{OS: label}) != legacy {
			t.Errorf("%q: legacy=%v", label, !legacy)
		}
	}
}

// Saved copies of the inventory rules as v0.16.22 (no dedupe_by) and v0.16.23
// (one row per server port) shipped them migrate; edited copies do not.
func TestShowcaseInventoryMigrationPreservesCustomizations(t *testing.T) {
	pack := exampleRules(t, "http_technology_fingerprinting.yml")
	for _, current := range pack {
		if !current.Enabled {
			continue
		}
		for release, dedupeBy := range [][]string{nil, {"ServerIP", "ServerPort"}} {
			old := current.SavedCopy()
			old.DedupeBy = dedupeBy
			digest := sha256.Sum256(legacyComparable(&old))
			if legacyDigestSets[release][old.Name] != hex.EncodeToString(digest[:]) {
				t.Fatalf("snapshot %d missing or altered: %s", release, old.Name)
			}
			if got := migrateLegacyPredicate(current, &old); !slices.Equal(got.DedupeBy, current.DedupeBy) {
				t.Fatalf("saved rule did not migrate: %s", old.Name)
			}
			old.Expression += " && StatusCode == 200"
			if got := migrateLegacyPredicate(current, &old); !slices.Equal(got.DedupeBy, dedupeBy) {
				t.Fatalf("operator rule overwritten: %s", old.Name)
			}
		}
	}
}

func TestShowcaseDNSCooldownFoldsQuestionCase(t *testing.T) {
	rule := exampleRules(t, "threshold_detections.yml")["DNS Beaconing Pattern"]
	count := 0
	r, err := NewAuditReplay(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(*types.Alert) error { count++; return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		name := "C2.Example.org"
		if i%2 == 0 {
			name = "c2.example.ORG"
		}
		if _, err := r.Evaluate(dnsMessage(at(time.Duration(i)*time.Second), "10.0.0.2", "8.8.8.8", name, 1, false)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.Finalize(); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("one name generated %d alerts", count)
	}
}

func TestShowcaseTraversalPairCooldownAndRearm(t *testing.T) {
	rule := exampleRules(t, "web_attacks.yml")["Directory Traversal"]
	count := 0
	r, err := NewAuditReplay(&Config{Rules: []*Rule{rule}}, alertWriterFunc(func(*types.Alert) error { count++; return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		at  time.Duration
		dst string
	}{{0, "192.168.1.234"}, {600 * time.Second, "192.168.1.234"}, {900 * time.Second, "192.168.1.234"}, {901 * time.Second, "192.168.1.235"}, {1800 * time.Second, "192.168.1.234"}} {
		if _, err := r.Evaluate(&types.HTTP{Timestamp: at(v.at), SrcIP: "10.0.2.15", DstIP: v.dst, Method: "GET", URL: "/../../fixture"}); err != nil {
			t.Fatal(err)
		}
	}
	if count != 3 {
		t.Fatal("pair cooldown or rearm failed", count)
	}
}

func TestHTTPSHygieneRequiresObservedTLS(t *testing.T) {
	pack := exampleRules(t, "http_security_headers.yml")
	record := &types.HTTP{Method: "GET", SrcIP: "10.0.0.2", DstIP: "10.0.0.3", DstPort: 443, Proto: "HTTP/1.1", StatusCode: 200, ResponseHeader: map[string]string{"Set-Cookie": "session=fixture"}}
	for _, name := range []string{"Missing HSTS Header", "Cookie Without Secure Flag on HTTPS"} {
		if matches(t, pack[name], record) {
			t.Fatal("port alone asserted TLS", name)
		}
		record.ParseQualifications = []string{"decrypted-tls-key-log"}
		if !matches(t, pack[name], record) {
			t.Fatal("decrypted HTTPS was missed", name)
		}
		record.ParseQualifications = nil
	}
}
