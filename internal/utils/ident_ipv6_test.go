package utils

import "testing"

func TestIPv6FlowIdentReversal(t *testing.T) {
	for _, flow := range []string{"2001:db8::1:1234->2001:db8::2:80", "[2001:db8::1]:1234->[2001:db8::2]:80"} {
		reversed := ReverseFlowIdent(flow)
		if reversed == "" || ReverseFlowIdent(reversed) != flow {
			t.Fatal("IPv6 flow identity lost", flow)
		}
		a, p, b, q := ParseFlowIdent(reversed)
		if a != "2001:db8::2" || p != "80" || b != "2001:db8::1" || q != "1234" {
			t.Fatal(a, p, b, q)
		}
	}
}
