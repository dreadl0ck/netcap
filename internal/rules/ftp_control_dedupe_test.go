package rules

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

func ftpFlow(src string, srcPort int, at time.Time) *types.Connection {
	ns := at.UnixNano()
	return &types.Connection{
		TransportProto: "TCP", SrcIP: src, SrcPort: strconv.Itoa(srcPort), DstIP: "10.50.0.21", DstPort: "21",
		TimestampFirst: ns, TimestampLast: ns + int64(time.Second), CounterSemantics: "tuple-cumulative", TCPInitiatorObserved: true, Established: true,
		PacketsClientToServer: 6, PacketsServerToClient: 6, AppPayloadSize: 120,
	}
}

// E7: an FTP brute force opens one control connection per attempt, and the
// per-connection service key raised 1,316 alerts for one client/server pair
// (GeNIS bruteforce-ftp). The stock rule now alerts once per pair and hour.
func TestFTPControlChannelGroupsConnectionsPerPair(t *testing.T) {
	embedded, err := LoadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	ftp := embeddedRule(t, embedded, "FTP Control Channel Detected")
	if ftp.Type != "Connection" || !slices.Equal(ftp.DedupeBy, packetServiceKey) || ftp.DedupeWindow != 3600 || !ftp.CountSuppressed {
		t.Fatalf("stock FTP rule: type=%s dedupe=%v window=%d count=%v", ftp.Type, ftp.DedupeBy, ftp.DedupeWindow, ftp.CountSuppressed)
	}
	var alerts []*types.Alert
	replay, err := NewAuditReplay(&Config{Rules: []*Rule{ftp}}, alertWriterFunc(func(a *types.Alert) error { alerts = append(alerts, a); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_765_000_000, 0)
	var records []types.AuditRecord
	for i := range 200 {
		records = append(records, ftpFlow("10.50.0.5", 40000+i, base.Add(time.Duration(i)*5*time.Second)))
	}
	records = append(records, ftpFlow("10.50.0.6", 50000, base.Add(time.Minute))) // second client
	records = append(records, ftpFlow("10.50.0.5", 45000, base.Add(2*time.Hour))) // next window
	feed(t, replay, records...)
	if _, err := replay.Finalize(); err != nil {
		t.Fatal(err)
	}
	per := map[string]int{}
	for _, a := range alerts {
		per[a.SrcIP]++
	}
	if len(alerts) != 3 || per["10.50.0.5"] != 2 || per["10.50.0.6"] != 1 {
		t.Fatalf("alerts %d per client %v, want 2 + 1", len(alerts), per)
	}
}

// Packet service rules without a dedupe_window keep the per-connection key.
func TestServiceFlowsWithoutWindowStayPerConnection(t *testing.T) {
	config := &Config{ConnectionPortGates: true, Rules: []*Rule{{Name: "svc", Type: "TCP", Expression: "(DstPort == 21)" + packetServiceGate, Severity: "medium", Enabled: true, DedupeBy: slices.Clone(packetServiceKey)}}}
	config.useServiceFlows()
	if r := config.Rules[0]; r.Type != "Connection" || !slices.Equal(r.DedupeBy, flowServiceKey) {
		t.Fatalf("unwindowed rule: type=%s dedupe=%v", r.Type, r.DedupeBy)
	}
	config.Rules[0] = &Rule{Name: "svc", Type: "TCP", Expression: "(DstPort == 21)" + packetServiceGate, Severity: "medium", Enabled: true, DedupeBy: slices.Clone(packetServiceKey), DedupeWindow: 60}
	config.useServiceFlows()
	config.useServiceFlows()
	if r := config.Rules[0]; r.Type != "Connection" || !slices.Equal(r.DedupeBy, packetServiceKey) || !isWindowedServiceRule(r) {
		t.Fatalf("windowed rule: type=%s dedupe=%v", r.Type, r.DedupeBy)
	}
}

// Unchanged saved copies of the v0.17.2 defaults (WebUI saves) follow the
// fixed rules; edited copies stay the operator's.
func TestLegacyV0172SavedCopiesMigrate(t *testing.T) {
	embedded, err := LoadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	snapshots := legacyDigestSets[2]
	if len(snapshots) != 4 {
		t.Fatalf("v0.17.2 snapshots %d", len(snapshots))
	}
	for name := range snapshots {
		current := embeddedRule(t, embedded, name)
		old := current.SavedCopy()
		if name == "FTP Control Channel Detected" {
			old.DedupeBy, old.DedupeWindow, old.CountSuppressed = slices.Clone(flowServiceKey), 0, false
		} else {
			old.DedupeOptional = nil
		}
		if legacyDigest(&old) != snapshots[name] {
			t.Fatalf("%s: snapshot does not match the v0.17.2 definition", name)
		}
		got := migrateLegacyPredicate(current, &old)
		if !slices.Equal(got.DedupeBy, current.DedupeBy) || got.DedupeWindow != current.DedupeWindow || !slices.Equal(got.DedupeOptional, current.DedupeOptional) {
			t.Fatalf("%s: saved v0.17.2 copy did not migrate: %+v", name, got)
		}
		old.Severity = "critical"
		if got := migrateLegacyPredicate(current, &old); got.Severity != "critical" {
			t.Fatalf("%s: operator copy overwritten", name)
		}
	}
	// Pre-v0.17 packet-form saves of the FTP rule migrate too.
	current := embeddedRule(t, embedded, "FTP Control Channel Detected")
	packet := current.SavedCopy()
	packet.Type, packet.Expression, packet.DedupeBy, packet.DedupeWindow, packet.CountSuppressed = "TCP", "(DstPort == 21) && ACK && PayloadSize > 0", slices.Clone(packetServiceKey), 0, false
	if got := migrateLegacyPredicate(current, &packet); got.Type != "Connection" || got.DedupeWindow != 3600 {
		t.Fatalf("packet-form FTP save did not migrate: %+v", got)
	}
}
