package collector

import (
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
)

// Without -include the numerical profile used to report a "conflict with
// -include" although no -include was given; it must say -include is required.
func TestNumericalProfileWithoutIncludeAsksForInclude(t *testing.T) {
	c := &Collector{config: &Config{DecoderConfig: &config.Config{ObservationProfile: "numerical"}}}
	err := c.validateObservationProfile()
	if err == nil || !strings.Contains(err.Error(), "requires -include") || strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("got %v, want a requires -include error", err)
	}
}
