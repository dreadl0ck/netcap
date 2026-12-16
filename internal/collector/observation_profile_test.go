package collector

import (
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
)

func TestNumericalProfileValidation(t *testing.T) {
	c := &Collector{config: &Config{NetworkDetection: true, FlowExports: true, ReassembleConnections: true,
		DecoderConfig: &config.Config{ObservationProfile: "numerical", IncludeDecoders: "Connection"}}}
	if err := c.validateObservationProfile(); err != nil {
		t.Fatal(err)
	}
	if len(c.config.DecoderConfig.PseudonymKey) != 32 || c.config.NetworkDetection || c.config.FlowExports || c.config.ReassembleConnections {
		t.Fatalf("profile did not restrict outputs: %+v", c.config)
	}
	for _, d := range []*config.Config{
		{ObservationProfile: "numerical", IncludeDecoders: "Connection,HTTP"},
		{ObservationProfile: "numerical"},
		{ObservationProfile: "numerical", IncludeDecoders: "Connection", IncludePayloads: true},
		{ObservationProfile: "numerical", IncludeDecoders: "Connection", ExportMetrics: true},
		{ObservationProfile: "raw"},
	} {
		c := &Collector{config: &Config{DecoderConfig: d}}
		if err := c.validateObservationProfile(); err == nil || !strings.Contains(err.Error(), "profile") {
			t.Fatalf("%+v accepted: %v", d, err)
		}
	}
}
