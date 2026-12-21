package dnsquery

import (
	"math"
	"testing"
)

func TestTunnelNameHasHighEntropyAndLongLabels(t *testing.T) {
	benign := AnalyzeName("www.example.com")
	tunnel := AnalyzeName("a8f3c91e0b77d2aa.exfil.example.com")
	if tunnel.QNameEntropy <= benign.QNameEntropy {
		t.Fatalf("tunnel entropy %v <= benign %v", tunnel.QNameEntropy, benign.QNameEntropy)
	}
	if tunnel.MaxLabelLen < 16 || tunnel.LabelCount != 4 || tunnel.DigitRatio == 0 || tunnel.HexRatio == 0 {
		t.Fatalf("tunnel lexical features: %+v", tunnel)
	}
	if tunnel.BaseDomain != "example.com" || tunnel.Subdomain == "" {
		t.Fatalf("base/subdomain: %+v", tunnel)
	}
}

func TestUpperAndConsonantRatios(t *testing.T) {
	got := AnalyzeName("AbCdEfGh.example.COM")
	if got.UpperRatio == 0 {
		t.Fatalf("uppercase ratio: %+v", got)
	}
	if got.ConsonantRatio <= 0 || got.ConsonantRatio > 1 {
		t.Fatalf("consonant ratio: %+v", got)
	}
}

func TestFlowSummaryTXTAndAsymmetry(t *testing.T) {
	var flow FlowState
	flow.ObserveQuery("chunk1.tun.example.com", 16, 80)
	flow.ObserveQuery("chunk2.tun.example.com", 16, 82)
	flow.ObserveResponse(0, 200)
	flow.ObserveResponse(3, 90)
	sum := flow.Snapshot()
	if !sum.Present || !sum.TXT || sum.UniqueQNames != 2 || sum.UniqueSubdomains != 2 {
		t.Fatalf("flow summary: %+v", sum)
	}
	if sum.NXDomainRate != 0.5 {
		t.Fatalf("nxdomain rate %v", sum.NXDomainRate)
	}
	if sum.LenAsymmetry <= 0 {
		t.Fatalf("expected response-heavy asymmetry, got %v", sum.LenAsymmetry)
	}
}

func TestHostUniqueSubdomainsAreCausal(t *testing.T) {
	tr := NewHostTracker()
	tr.Observe("s", "192.0.2.10", "aaa.tun.example.com", 1e9, 1)
	tr.Observe("s", "192.0.2.10", "bbb.tun.example.com", 3e9, 3)
	if n := tr.UniqueSubdomains("s", "192.0.2.10", "example.com", 1e9, 1); n != 1 {
		t.Fatalf("future subdomain leaked: %d", n)
	}
	if n := tr.UniqueSubdomains("s", "192.0.2.10", "example.com", 3e9, 3); n != 2 {
		t.Fatalf("later unique subdomains: %d", n)
	}
}

func TestAsymmetryEmptyIsZero(t *testing.T) {
	if Asymmetry(0, 0) != 0 || math.IsNaN(Asymmetry(0, 0)) {
		t.Fatal("empty asymmetry")
	}
}
