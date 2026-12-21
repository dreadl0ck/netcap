package l2context

import "testing"

func TestARPChurnAndGratuitousAreCausal(t *testing.T) {
	tr := New()
	tr.Observe(Observation{At: 1e9, Ordinal: 1, Scope: "s", SrcMAC: "02:00:00:00:00:01", ARPOp: 1, ARPSPA: "192.0.2.10", ARPSHA: "02:00:00:00:00:01", SrcIP: "192.0.2.10"})
	tr.Observe(Observation{At: 2e9, Ordinal: 2, Scope: "s", SrcMAC: "02:00:00:00:00:aa", ARPOp: 2, Gratuitous: true, ARPSPA: "192.0.2.10", ARPSHA: "02:00:00:00:00:aa", SrcIP: "192.0.2.10", Broadcast: true, DstMAC: "ff:ff:ff:ff:ff:ff"})
	early := tr.Lookup("s", "192.0.2.10", "192.0.2.20", "02:00:00:00:00:01", "02:00:00:00:00:02", 1e9, 1)
	if early.SrcMACsPerIP != 1 || early.SrcGratuitousARP300s != 0 || early.SrcMACMismatch {
		t.Fatalf("future ARP leaked into earlier snapshot: %+v", early)
	}
	late := tr.Lookup("s", "192.0.2.10", "192.0.2.20", "02:00:00:00:00:01", "02:00:00:00:00:02", 2e9, 2)
	if late.SrcMACsPerIP != 2 || late.SrcMACChurn300s != 1 || late.SrcGratuitousARP300s != 1 || !late.SrcMACMismatch {
		t.Fatalf("later snapshot missing ARP churn: %+v", late)
	}
	if late.Broadcast300s != 1 || late.UnsolicitedARP300s != 1 {
		t.Fatalf("broadcast/unsolicited counts: %+v", late)
	}
}

func TestBroadcastFloodRateAndMACFanout(t *testing.T) {
	tr := New()
	for i := 0; i < 5; i++ {
		tr.Observe(Observation{
			At: int64(i+1) * 1e9, Ordinal: uint64(i + 1), Scope: "s",
			SrcMAC: "02:00:00:00:00:99", DstMAC: "ff:ff:ff:ff:ff:ff", Broadcast: true,
			ARPOp: 1, ARPSPA: "192.0.2.10", ARPSHA: "02:00:00:00:00:99",
		})
		tr.Observe(Observation{
			At: int64(i+1)*1e9 + 1, Ordinal: uint64(10 + i), Scope: "s",
			ARPOp: 2, ARPSPA: "192.0.2.11", ARPSHA: "02:00:00:00:00:99",
		})
	}
	got := tr.Lookup("s", "192.0.2.10", "192.0.2.11", "02:00:00:00:00:99", "", 6e9, 20)
	if got.Broadcast300s != 5 || got.BroadcastRate <= 0 {
		t.Fatalf("macof-style broadcast rate: %+v", got)
	}
	if got.SrcIPsPerMAC != 2 {
		t.Fatalf("multiple IPs per MAC: %+v", got)
	}
}

func TestLookupIsDeterministic(t *testing.T) {
	tr := New()
	tr.Observe(Observation{At: 5, Ordinal: 1, Scope: "s", ARPOp: 1, ARPSPA: "10.0.0.1", ARPSHA: "02:00:00:00:00:01"})
	a := tr.Lookup("s", "10.0.0.1", "10.0.0.2", "02:00:00:00:00:01", "", 5, 1)
	b := tr.Lookup("s", "10.0.0.1", "10.0.0.2", "02:00:00:00:00:01", "", 5, 1)
	if a != b {
		t.Fatalf("nondeterministic lookup: %+v vs %+v", a, b)
	}
}
