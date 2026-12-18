package types

import "strconv"

// Measurement bits are protobuf field numbers. A set bit means that scalar was
// measured, including a measured zero; a clear bit means the stored zero is
// absence. ConnectionDirectionStatistics, ConnectionStatistics and each
// ConnectionPrefix entry use the field numbers of their own message.
const (
	MeasuredDirectionPackets      uint32 = 1
	MeasuredDirectionPayload      uint32 = 2
	MeasuredDirectionSmallPayload uint32 = 3
	MeasuredDirectionMinWireBytes uint32 = 4
	MeasuredDirectionMaxWireBytes uint32 = 5
	MeasuredDirectionMeanWire     uint32 = 6
	MeasuredDirectionM2Wire       uint32 = 7
	MeasuredDirectionGaps         uint32 = 8
	MeasuredDirectionMinGapNS     uint32 = 9
	MeasuredDirectionMaxGapNS     uint32 = 10
	MeasuredDirectionMeanGapNS    uint32 = 11
	MeasuredDirectionM2GapNS      uint32 = 12
	MeasuredDirectionLastNS       uint32 = 13

	MeasuredStatisticsIdlePeriods uint32 = 9
	MeasuredStatisticsIdleNS      uint32 = 10
	MeasuredStatisticsLastNS      uint32 = 11
	MeasuredStatisticsLatePackets uint32 = 12

	MeasuredPrefixWireBytes    uint32 = 4
	MeasuredPrefixPayloadBytes uint32 = 5
	MeasuredPrefixGapNS        uint32 = 6
	MeasuredPrefixTCPFlags     uint32 = 7
	MeasuredPrefixOrdinal      uint32 = 8
)

// SetMeasured returns bits with each field number marked present.
func SetMeasured(bits uint64, fields ...uint32) uint64 {
	for _, field := range fields {
		bits |= uint64(1) << field
	}
	return bits
}

// HasMeasured reports whether field was measured, including a measured zero.
func HasMeasured(bits uint64, field uint32) bool {
	return bits&(uint64(1)<<field) != 0
}

// MeasurementHeaders are the connection d-table columns for presence-aware values.
func MeasurementHeaders() []string {
	return []string{
		"ClientMinGapNS", "ClientMinWireBytes", "ServerMinGapNS", "ServerMinWireBytes",
		"PrefixGapNS", "PrefixPayloadBytes", "SrcDeviceID", "DstDeviceID", "AvailablePacketNS",
	}
}

// MeasurementCells projects presence-aware measurements. An unmeasured scalar is
// an empty cell; a measured zero is the rendered zero. num is used only for a
// present numeric value, text for the string columns.
func (c *Connection) MeasurementCells(num func(string, int64) string, text func(string, string) string) []string {
	stats := c.GetStatistics()
	return []string{
		directionCell("ClientMinGapNS", stats.GetClient(), MeasuredDirectionMinGapNS, directionGap, num),
		directionCell("ClientMinWireBytes", stats.GetClient(), MeasuredDirectionMinWireBytes, directionWire, num),
		directionCell("ServerMinGapNS", stats.GetServer(), MeasuredDirectionMinGapNS, directionGap, num),
		directionCell("ServerMinWireBytes", stats.GetServer(), MeasuredDirectionMinWireBytes, directionWire, num),
		prefixCell("PrefixGapNS", c.Prefix, MeasuredPrefixGapNS, prefixGaps(c.Prefix), text),
		prefixCell("PrefixPayloadBytes", c.Prefix, MeasuredPrefixPayloadBytes, prefixPayloads(c.Prefix), text),
		text("SrcDeviceID", c.SrcDeviceID),
		text("DstDeviceID", c.DstDeviceID),
		num("AvailablePacketNS", c.AvailablePacketNS),
	}
}

func directionCell(name string, d *ConnectionDirectionStatistics, field uint32, value func(*ConnectionDirectionStatistics) int64, num func(string, int64) string) string {
	if d == nil || !HasMeasured(d.Measured, field) {
		return ""
	}
	return num(name, value(d))
}

func directionGap(d *ConnectionDirectionStatistics) int64 { return d.MinGapNS }

func directionWire(d *ConnectionDirectionStatistics) int64 { return int64(d.MinWireBytes) }

func prefixGaps(p *ConnectionPrefix) []int64 {
	if p == nil {
		return nil
	}
	return p.GapNS
}

func prefixPayloads(p *ConnectionPrefix) []int64 {
	if p == nil {
		return nil
	}
	out := make([]int64, len(p.PayloadBytes))
	for i, n := range p.PayloadBytes {
		out[i] = int64(n)
	}
	return out
}

func prefixCell(name string, p *ConnectionPrefix, field uint32, values []int64, text func(string, string) string) string {
	if !prefixMeasured(p, field) {
		return ""
	}
	return text(name, prefixColumn(p, field, values))
}

func prefixMeasured(p *ConnectionPrefix, field uint32) bool {
	if p == nil {
		return false
	}
	for _, bits := range p.EntryMeasured {
		if HasMeasured(uint64(bits), field) {
			return true
		}
	}
	return false
}

func prefixColumn(p *ConnectionPrefix, field uint32, values []int64) string {
	if p == nil || len(values) == 0 {
		return ""
	}
	parts := make([]string, len(values))
	for i, value := range values {
		var bits uint64
		if i < len(p.EntryMeasured) {
			bits = uint64(p.EntryMeasured[i])
		}
		if HasMeasured(bits, field) {
			parts[i] = strconv.FormatInt(value, 10)
		}
	}
	out := ""
	for i, part := range parts {
		if i > 0 {
			out += ";"
		}
		out += part
	}
	return out
}
