package webui

import (
	"slices"
	"testing"

	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

// A fingerprint row lists the hosts it describes: the sender of a certificate,
// and the configured client or the server of a DHCP message.
func TestFingerprintInventoryCreditsTheDescribedHost(t *testing.T) {
	dir := t.TempDir()
	writeTimelineAuditFile(t, dir, "TLSCertificate", types.Type_NC_TLSCertificate, []proto.Message{
		&types.TLSCertificate{Timestamp: 1, SrcIP: "192.0.2.2", DstIP: "192.0.2.1", Ja4X: "server-cert", CertificateSender: "server"},
		&types.TLSCertificate{Timestamp: 2, SrcIP: "192.0.2.1", DstIP: "192.0.2.2", Ja4X: "client-cert", CertificateSender: "client"},
	})
	writeTimelineAuditFile(t, dir, "DHCPv4", types.Type_NC_DHCPv4, []proto.Message{
		&types.DHCPv4{Timestamp: 1, Operation: 1, ClientIP: "0.0.0.0", YourClientIP: "0.0.0.0", Fingerprint: "53,55"},
		&types.DHCPv4{Timestamp: 2, Operation: 1, ClientIP: "192.0.2.10", YourClientIP: "0.0.0.0", Fingerprint: "53,55,61"},
		&types.DHCPv4{Timestamp: 3, Operation: 2, ClientIP: "0.0.0.0", YourClientIP: "192.0.2.10", ServerIdentifier: "192.0.2.254", Fingerprint: "53,54,51"},
	})
	rows, err := readFingerprints(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, row := range rows {
		hosts := slices.Clone(row.Hosts)
		slices.Sort(hosts)
		got[row.Type+":"+row.Fingerprint] = hosts
	}
	want := map[string][]string{
		"JA4X:server-cert": {"192.0.2.2"},
		"JA4X:client-cert": {"192.0.2.1"},
		"DHCP:53,55":       {},
		"DHCP:53,55,61":    {"192.0.2.10"},
		"DHCP:53,54,51":    {"192.0.2.254"},
	}
	for key, hosts := range want {
		if have, ok := got[key]; !ok || !slices.Equal(have, hosts) {
			t.Errorf("%s hosts = %v (present %v), want %v", key, have, ok, hosts)
		}
	}
}
