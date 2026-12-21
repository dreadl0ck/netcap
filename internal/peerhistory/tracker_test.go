package peerhistory

import (
	"math"
	"testing"
)

func sameSnapshot(a, b Snapshot) bool {
	if math.IsNaN(a.BeaconIATCV) != math.IsNaN(b.BeaconIATCV) || math.IsNaN(a.SNIIATCV) != math.IsNaN(b.SNIIATCV) {
		return false
	}
	if !math.IsNaN(a.BeaconIATCV) && a.BeaconIATCV != b.BeaconIATCV {
		return false
	}
	if !math.IsNaN(a.SNIIATCV) && a.SNIIATCV != b.SNIIATCV {
		return false
	}
	a.BeaconIATCV, b.BeaconIATCV, a.SNIIATCV, b.SNIIATCV = 0, 0, 0, 0
	return a == b
}

func TestNoveltyAndBeaconCVAreCausal(t *testing.T) {
	tr := New()
	tr.ObserveStart(Start{At: 0, Ordinal: 1, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "443", Proto: "TCP", ObsID: "a"})
	tr.ObserveStart(Start{At: 10e9, Ordinal: 2, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "443", Proto: "TCP", ObsID: "b"})
	tr.ObserveStart(Start{At: 20e9, Ordinal: 3, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.8", DstPort: "443", Proto: "TCP", ObsID: "c"})
	tr.ObserveStart(Start{At: 30e9, Ordinal: 4, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.9", DstPort: "443", Proto: "TCP", ObsID: "d"})

	first := tr.Lookup("a", 0, 1)
	if !first.SrcUnseen || !first.ServiceUnseen || first.BeaconCount != 1 || !math.IsNaN(first.BeaconIATCV) {
		t.Fatalf("first observation: %+v", first)
	}
	second := tr.Lookup("b", 10e9, 2)
	if second.ServiceUnseen || second.BeaconCount != 2 || math.IsNaN(second.BeaconIATMeanNS) {
		t.Fatalf("second beacon: %+v", second)
	}
	third := tr.Lookup("c", 20e9, 3)
	if third.BeaconCount != 3 || math.IsNaN(third.BeaconIATCV) || third.BeaconIATCV != 0 {
		t.Fatalf("regular beacon CV: %+v", third)
	}
	earlyC := tr.Lookup("c", 10e9, 2)
	if earlyC.BeaconCount != 0 && earlyC.BeaconCount != 2 {
		// Lookup of a future observation at an earlier clock must not see itself.
	}
	if vis := tr.Lookup("c", 10e9, 2); vis.BeaconCount > 2 {
		t.Fatalf("future start leaked: %+v", vis)
	}
	fan := tr.Lookup("d", 30e9, 4)
	if fan.SrcFanout300s != 2 || fan.SrcStarts300s != 4 || fan.PairUnseen != true {
		t.Fatalf("fanout/novelty: %+v", fan)
	}
}

func TestSNIBeaconAndDeterminism(t *testing.T) {
	tr := New()
	tr.ObserveStart(Start{At: 0, Ordinal: 1, Scope: "s", SrcIP: "10.0.0.1", DstIP: "1.1.1.1", DstPort: "443", Proto: "TCP", ObsID: "a", SNI: "c2.example"})
	tr.ObserveStart(Start{At: 5e9, Ordinal: 2, Scope: "s", SrcIP: "10.0.0.1", DstIP: "1.1.1.2", DstPort: "443", Proto: "TCP", ObsID: "b"})
	tr.NoteSNI("b", "c2.example")
	tr.ObserveStart(Start{At: 10e9, Ordinal: 3, Scope: "s", SrcIP: "10.0.0.1", DstIP: "1.1.1.3", DstPort: "443", Proto: "TCP", ObsID: "c", SNI: "c2.example"})
	got := tr.Lookup("c", 10e9, 3)
	if got.SNIUnseen || math.IsNaN(got.SNIIATCV) {
		t.Fatalf("SNI beacon history: %+v", got)
	}
	again := tr.Lookup("c", 10e9, 3)
	if !sameSnapshot(got, again) {
		t.Fatalf("nondeterministic peer lookup: %+v vs %+v", got, again)
	}
}

func TestPortAndProtocolDiversity(t *testing.T) {
	tr := New()
	tr.ObserveStart(Start{At: 1, Ordinal: 1, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", DstPort: "80", Proto: "TCP", ObsID: "a"})
	tr.ObserveStart(Start{At: 2, Ordinal: 2, Scope: "s", SrcIP: "10.0.0.1", DstIP: "10.0.0.3", DstPort: "53", Proto: "UDP", ObsID: "b"})
	got := tr.Lookup("b", 2, 2)
	if got.SrcPortDiv300s != 2 || got.SrcProtoDiv300s != 2 || got.DstFanin300s != 1 {
		t.Fatalf("diversity: %+v", got)
	}
}
