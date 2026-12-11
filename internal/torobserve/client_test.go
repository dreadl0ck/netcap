package torobserve

import (
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

func TestClientPropagationRequiresCorroborationAndScope(t *testing.T) {
	var index Index
	c := &types.Connection{TimestampFirst: int64(time.Hour), SrcIP: "10.0.0.2", DstIP: "93.184.216.34", NetworkScope: "if:1", TCPInitiatorObserved: true, Ja4: "t12d_foo_bar", Sni: "www.abcdefghijkl.com", Applications: []string{"TOR"}}
	index.Seed(c)
	copy := *c
	copy.Applications = nil
	copy.DstIP = "93.184.216.35"
	copy.Sni = "www.bcdefghijklm.net"
	if got := index.Evidence(&copy); got != "client-ja4-sni" {
		t.Fatalf("matched evidence %q", got)
	}
	for _, mutate := range []func(*types.Connection){
		func(c *types.Connection) { c.NetworkScope = "if:2" },
		func(c *types.Connection) { c.SrcIP = "10.0.0.3" },
		func(c *types.Connection) { c.Ja4 = "different" },
		func(c *types.Connection) { c.Sni = "ordinary.example.com" },
		func(c *types.Connection) { c.TCPInitiatorObserved = false },
		func(c *types.Connection) { c.TimestampFirst += int64(time.Hour) },
	} {
		negative := copy
		mutate(&negative)
		if got := index.Evidence(&negative); got != "" {
			t.Fatalf("uncorroborated match: %+v", negative)
		}
	}
}
