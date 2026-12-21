package mlfeatures

import (
	"math"
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

func TestSchemaWidthsAndV08Prefix(t *testing.T) {
	if len(V08Names) != 36 {
		t.Fatalf("v0.8 width %d", len(V08Names))
	}
	if len(Names(SchemaV09)) != len(V08Names)+len(V09ExtraNames) {
		t.Fatalf("v0.9 width %d", len(Names(SchemaV09)))
	}
	c := &types.Connection{DNSContext: &types.ConnectionDNSContext{HasPriorDNS: true, DNSQNameEntropy: 1.5}}
	v08 := Vector(c, SchemaV08)
	v09 := Vector(c, SchemaV09)
	if len(v08) != 36 || len(v09) != 36+len(V09ExtraNames) {
		t.Fatalf("vector widths %d %d", len(v08), len(v09))
	}
	for i := range v08 {
		if v08[i] != v09[i] {
			t.Fatalf("v0.8 prefix changed at %d: %v vs %v", i, v08[i], v09[i])
		}
	}
	if v08[0] != 1 || v08[3] != 1.5 {
		t.Fatalf("dns context packing: %v", v08[:5])
	}
}

func TestMissingV09ObjectsUseZeroAndNaNCV(t *testing.T) {
	vals := Vector(&types.Connection{}, SchemaV09)
	if vals[36] != 0 || vals[52] != 0 { // l2_src_arp, dnsq_present
		t.Fatalf("missing objects should be zero: %v %v", vals[36], vals[52])
	}
	if !math.IsNaN(vals[36+45]) || !math.IsNaN(vals[36+46]) {
		t.Fatalf("missing beacon CVs should be NaN: %v %v", vals[36+45], vals[36+46])
	}
}

func TestV09PacksContextFields(t *testing.T) {
	c := &types.Connection{
		L2Context:   &types.ConnectionL2Context{SrcARP300S: 4, Broadcast300S: 9, SrcMACMismatch: true},
		DNSQuery:    &types.ConnectionDNSQuery{Present: true, QNameEntropy: 3.2, TXT: true, QueryCount: 2},
		PeerHistory: &types.ConnectionPeerHistory{BeaconCount: 3, BeaconIATCV: 0.01, ServiceUnseen: true},
	}
	vals := Vector(c, SchemaV09)
	if vals[36] != 4 || vals[46] != 9 || vals[50] != 1 {
		t.Fatalf("l2 pack: %v", vals[36:52])
	}
	if vals[52] != 1 || vals[53] != 3.2 || vals[66] != 1 {
		t.Fatalf("dns pack: present=%v entropy=%v txt=%v", vals[52], vals[53], vals[66])
	}
	if vals[36+43] != 3 || vals[36+45] != 0.01 || vals[36+41] != 1 {
		t.Fatalf("peer pack: count=%v cv=%v unseen=%v", vals[36+43], vals[36+45], vals[36+41])
	}
}
