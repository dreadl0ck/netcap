package collector

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"

	"github.com/dreadl0ck/netcap/internal/decoder/packet"
)

// validateObservationProfile admits the numerical profile only with settings
// whose outputs are limited to the pseudonymized Connection records.
func (c *Collector) validateObservationProfile() error {
	d := c.config.DecoderConfig
	switch d.ObservationProfile {
	case "":
		return nil
	case packet.ProfileNumerical:
	default:
		return fmt.Errorf("unknown observation profile %q", d.ObservationProfile)
	}
	var conflicts []string
	hasConnection, onlyAllowed := false, true
	for name := range strings.SplitSeq(d.IncludeDecoders, ",") {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "connection":
			hasConnection = true
		case "dns", "ntp", "enip":
		case "deviceprofile":
			onlyAllowed = onlyAllowed && d.DeviceProfileSnapshots
		default:
			onlyAllowed = false
		}
	}
	for name, set := range map[string]bool{
		"-include (Connection required; supports DNS, NTP, ENIP and DeviceProfile snapshots)": !hasConnection || !onlyAllowed,
		"-payload":             d.IncludePayloads,
		"-retain-packets":      c.config.RetainPackets,
		"-metrics":             d.ExportMetrics,
		"-elastic":             d.Elastic,
		"-unknown/error pcaps": c.config.WriteUnknownPackets || c.config.LogErrors,
	} {
		if set {
			conflicts = append(conflicts, name)
		}
	}
	sort.Strings(conflicts)
	if len(conflicts) > 0 {
		return fmt.Errorf("numerical profile conflicts with %s", strings.Join(conflicts, ", "))
	}
	// These write endpoints and names; Connection records do not need them.
	c.config.NetworkDetection, c.config.FlowExports, c.config.ReassembleConnections = false, false, false
	d.PseudonymKey = make([]byte, 32)
	_, err := rand.Read(d.PseudonymKey)
	return err
}
