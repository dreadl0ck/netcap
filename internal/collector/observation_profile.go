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
	hasConnection, onlyAllowed, streams := false, true, false
	for name := range strings.SplitSeq(d.IncludeDecoders, ",") {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "connection":
			hasConnection = true
		case "dns", "ntp", "enip":
		case "http", "ssh", "modbus", "tlsclienthello", "tlsserverhello", "smb":
			streams = true
		case "deviceprofile":
			onlyAllowed = onlyAllowed && d.DeviceProfileSnapshots
		default:
			onlyAllowed = false
		}
	}
	for name, set := range map[string]bool{
		"-include (Connection and allowlisted numerical decoders only)":             !hasConnection || !onlyAllowed,
		"stream exports require offline protobuf, reassembly and protocol evidence": streams && (c.captureKind != "file" || !d.ProtocolEvidence || !c.config.ReassembleConnections || !d.Proto || d.JSON || d.CSV || d.Debug || d.SaveConns || d.HexDump || d.FileStorage != ""),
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
	if strings.TrimSpace(d.IncludeDecoders) == "" {
		return fmt.Errorf("numerical profile requires -include with Connection and only allowlisted numerical decoders (DNS, NTP, ENIP, DeviceProfile, or stream decoders with -protocol-evidence), e.g. -include Connection")
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("numerical profile conflicts with %s", strings.Join(conflicts, ", "))
	}
	// These write endpoints and names; Connection records do not need them.
	c.config.NetworkDetection, c.config.FlowExports, c.config.ReassembleConnections = false, false, streams
	d.PseudonymKey = make([]byte, 32)
	_, err := rand.Read(d.PseudonymKey)
	if streams && err == nil {
		d.StreamProjection = packet.NumericalProjection(d.PseudonymKey)
	}
	return err
}
