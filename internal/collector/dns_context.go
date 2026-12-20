package collector

import (
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/dnsaudit"
	"github.com/dreadl0ck/netcap/internal/packetview"
)

func (c *Collector) observeDNSContext(packet gopacket.Packet) {
	if c.dnsContext == nil {
		return
	}
	ci := &packet.Metadata().CaptureInfo
	scope := packetview.Scope(packet)
	network := packet.NetworkLayer()
	if network == nil {
		return
	}
	source, destination := network.NetworkFlow().Src().String(), network.NetworkFlow().Dst().String()
	ordinal := packetOrdinal(packet)
	if udp, ok := packet.TransportLayer().(*layers.UDP); ok && (udp.SrcPort == 53 || udp.DstPort == 53) {
		if layer := packet.Layer(layers.LayerTypeDNS); layer != nil {
			if dns, ok := layer.(*layers.DNS); ok {
				record := dnsaudit.Record(dns, ci.Timestamp.UnixNano(), false)
				record.SrcIP, record.DstIP = source, destination
				record.SrcPort, record.DstPort = int32(udp.SrcPort), int32(udp.DstPort)
				c.dnsContext.ObserveOrdinal(record, scope, ordinal)
			}
		}
	}
	stamp := c.dnsContext.LookupOrdinal(scope, source, destination, ci.Timestamp.UnixNano(), ordinal)
	ci.AncillaryData = append(append([]any{}, ci.AncillaryData...), stamp)
}

func packetOrdinal(packet gopacket.Packet) uint64 {
	var ordinal uint64
	if context := packetview.FromCapture(packet.Metadata().CaptureInfo); context != nil {
		for _, ref := range context.Packets {
			if ref != nil && ref.Ordinal > ordinal {
				ordinal = ref.Ordinal
			}
		}
	}
	return ordinal
}
