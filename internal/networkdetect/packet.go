package networkdetect

import (
	"net/netip"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/packetview"
)

func PacketEvents(packet gopacket.Packet, scope Scope) []Event {
	if packet == nil || packet.NetworkLayer() == nil {
		return nil
	}
	scope = PacketScope(packet, scope)
	if len(scope.VLANs) > 4 {
		return nil
	}
	net := packet.NetworkLayer().NetworkFlow()
	ci := packet.Metadata().CaptureInfo
	at := ci.Timestamp
	if c := packetview.FromCapture(ci); c != nil && c.Reassembled {
		// Fragment evidence predates admission; using it here would make a newly
		// completed datagram late behind unrelated, already admitted packets.
		at = c.CompletedAt
	}
	base := Event{At: at.UnixNano(), Scope: scope, SrcIP: net.Src().String(), DstIP: net.Dst().String()}
	if layer := packet.Layer(layers.LayerTypeUDP); layer != nil {
		udp := layer.(*layers.UDP)
		base.SrcPort, base.DstPort = uint16(udp.SrcPort), uint16(udp.DstPort)
	}
	if layer := packet.Layer(layers.LayerTypeTCP); layer != nil {
		tcp := layer.(*layers.TCP)
		base.SrcPort, base.DstPort = uint16(tcp.SrcPort), uint16(tcp.DstPort)
	}
	var events []Event
	if udp, ok := packet.TransportLayer().(*layers.UDP); ok && len(udp.Payload) > 0 && packet.Layer(layers.LayerTypeDNS) == nil {
		destination, err := netip.ParseAddr(base.DstIP)
		if err == nil && destination.IsGlobalUnicast() && !destination.IsPrivate() {
			ev := base
			ev.Kind = "udp.contact"
			events = append(events, ev)
		}
	}
	if layer := packet.Layer(layers.LayerTypeDNS); layer != nil {
		dns := layer.(*layers.DNS)
		if packet.ErrorLayer() != nil {
			ev := base
			ev.Kind = "dns.malformed"
			events = append(events, ev)
		} else if !dns.QR || dns.ResponseCode == layers.DNSResponseCodeNXDomain && !dns.TC && dns.OpCode == layers.DNSOpCodeQuery {
			for n, q := range dns.Questions {
				if n >= 32 {
					break
				}
				if len(q.Name) > 253 {
					continue
				}
				ev := base
				ev.Kind = "dns"
				if dns.QR {
					if q.Class != layers.DNSClassIN || base.SrcPort != 53 {
						continue
					}
					// Attribute negative replies to the receiving client.
					ev.Kind = "dns.nxdomain"
					ev.SrcIP, ev.DstIP, ev.SrcPort, ev.DstPort = base.DstIP, base.SrcIP, base.DstPort, base.SrcPort
				}
				ev.Name = string(q.Name)
				ev.QType = uint16(q.Type)
				events = append(events, ev)
			}
		}
	}
	if layer := packet.Layer(layers.LayerTypeTCP); layer != nil {
		tcp := layer.(*layers.TCP)
		base.SrcPort = uint16(tcp.SrcPort)
		base.DstPort = uint16(tcp.DstPort)
		base.Seq = tcp.Seq
		base.Ack = tcp.Ack
		base.AckFlag = tcp.ACK
		base.Truncated = packet.Metadata().Truncated || ci.CaptureLength < ci.Length
		base.KeepAliveEligible = !base.Truncated && tcp.ACK && !tcp.SYN && !tcp.FIN && !tcp.RST
		if tcp.SYN && tcp.ACK && !tcp.RST {
			ev := base
			ev.Kind = "synack"
			events = append(events, ev)
		}
		if tcp.RST && tcp.ACK {
			ev := base
			ev.Kind = "refused"
			ev.SrcIP, ev.DstIP, ev.SrcPort, ev.DstPort = base.DstIP, base.SrcIP, base.DstPort, base.SrcPort
			events = append(events, ev)
		}
		if tcp.SYN && !tcp.ACK && !tcp.RST {
			ev := base
			ev.Kind = "syn"
			events = append(events, ev)
		}
		if len(tcp.Payload) > 0 {
			ev := base
			ev.Kind = "data"
			ev.Payload = tcp.Payload
			if tcp.SYN {
				ev.Seq++
			}
			events = append(events, ev)
		}
		if tcp.FIN || tcp.RST {
			ev := base
			ev.Kind = "end"
			ev.FIN = tcp.FIN && !tcp.RST
			ev.Seq += uint32(len(tcp.Payload))
			if tcp.SYN {
				ev.Seq++
			}
			events = append(events, ev)
		}
	}
	if layer := packet.Layer(layers.LayerTypeICMPv4); layer != nil {
		icmp := layer.(*layers.ICMPv4)
		if icmp.TypeCode.Type() == layers.ICMPv4TypeEchoRequest {
			ev := base
			ev.Kind = "icmp"
			ev.Seq = uint32(icmp.Id)<<16 | uint32(icmp.Seq)
			ev.Payload = icmp.Payload
			events = append(events, ev)
		}
	}
	if layer := packet.Layer(layers.LayerTypeICMPv6); layer != nil {
		icmp := layer.(*layers.ICMPv6)
		if icmp.TypeCode.Type() == layers.ICMPv6TypeEchoRequest {
			if echo := packet.Layer(layers.LayerTypeICMPv6Echo); echo != nil {
				header := echo.(*layers.ICMPv6Echo)
				ev := base
				ev.Kind = "icmp"
				ev.Seq = uint32(header.Identifier)<<16 | uint32(header.SeqNumber)
				ev.Payload = header.Payload
				events = append(events, ev)
			}
		}
	}
	return events
}

func PacketScope(packet gopacket.Packet, scope Scope) Scope {
	scope.VLANs = nil
	scope.Interface = packetview.ScopeInterface(packet, scope.Interface)
	for _, layer := range packet.Layers() {
		if vlan, ok := layer.(*layers.Dot1Q); ok {
			scope.VLANs = append(scope.VLANs, vlan.VLANIdentifier)
		}
	}
	return scope
}
