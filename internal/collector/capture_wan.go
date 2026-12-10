package collector

import (
	"encoding/binary"
	"fmt"
	"strconv"

	"github.com/dreadl0ck/netcap/internal/linkaudit"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// WAN, tunnel and capture-appliance link types. Each decoder follows the
// Wireshark dissector for the DLT: a recognised link header whose payload
// carries no IP is kept as an opaque link frame rather than reported as an
// unsupported link.
func captureWANDecoder(link layers.LinkType) gopacket.Decoder {
	switch link {
	case 106:
		return gopacket.DecodeFunc(decodeCLIP)
	case 107:
		return gopacket.DecodeFunc(func(data []byte, p gopacket.PacketBuilder) error {
			return decodeFrameRelayFrom(data, 0, busFrame(107, "Frame Relay"), p)
		})
	case 109:
		return gopacket.DecodeFunc(decodeENC)
	case 170, 171: // transparent- and frame-mapped GFP share the frame format
		return gopacket.DecodeFunc(func(data []byte, p gopacket.PacketBuilder) error { return decodeGFP(data, p, uint32(link)) })
	case 180:
		return gopacket.DecodeFunc(decodeJuniperFrameRelay)
	case 202:
		return gopacket.DecodeFunc(decodeKISS)
	case 259:
		return gopacket.DecodeFunc(decodeEPON)
	case 279:
		return gopacket.DecodeFunc(decodeEBHSCR)
	}
	return nil
}

// finishWANFrame is finishBusFrame with a payload that may end before the
// frame does (a trailing FCS).
func finishWANFrame(data []byte, header, end int, f *linkaudit.LinkFrame, p gopacket.PacketBuilder, next gopacket.Decoder, protocol string) error {
	end = min(max(end, header), len(data))
	if next != nil {
		f.PayloadProtocol = protocol
	}
	return finishBusFrame(data[:end], header, f, p, next)
}

// etherTypeNext returns the decoder for a Cisco HDLC or SNAP protocol type,
// or nil when gopacket has none.
func etherTypeNext(t uint16) (gopacket.Decoder, string) {
	switch layers.EthernetType(t) {
	case layers.EthernetTypeIPv4:
		return layers.LayerTypeIPv4, "IPv4"
	case layers.EthernetTypeIPv6:
		return layers.LayerTypeIPv6, "IPv6"
	}
	if layers.EthernetType(t).LayerType() == gopacket.LayerTypeZero {
		return nil, ""
	}
	return layers.EthernetType(t), layers.EthernetType(t).String()
}

func ipVersionNext(data []byte) (gopacket.Decoder, string) {
	if len(data) > 0 && data[0]>>4 == 4 {
		return layers.LayerTypeIPv4, "IPv4"
	}
	if len(data) > 0 && data[0]>>4 == 6 {
		return layers.LayerTypeIPv6, "IPv6"
	}
	return nil, ""
}

// DLT_ATM_CLIP: raw IP for VC multiplexing, or an LLC/SNAP header.
func decodeCLIP(data []byte, p gopacket.PacketBuilder) error {
	f := busFrame(106, "Linux ATM CLIP")
	if len(data) >= 8 && data[0] == 0xaa && data[1] == 0xaa && data[2] == 0x03 {
		f.Fields["oui"] = fmt.Sprintf("%06x", uint32(data[3])<<16|uint32(data[4])<<8|uint32(data[5]))
		next, name := etherTypeNext(binary.BigEndian.Uint16(data[6:8]))
		return finishWANFrame(data, 8, len(data), f, p, next, name)
	}
	next, name := ipVersionNext(data)
	return finishWANFrame(data, 0, len(data), f, p, next, name)
}

// DLT_ENC (OpenBSD IPsec): af and flags in the writer's byte order, SPI in
// network order. BSD address families never use the upper 16 bits.
func decodeENC(data []byte, p gopacket.PacketBuilder) error {
	if len(data) < 12 {
		p.SetTruncated()
		return badLink("ENC header shorter than 12 bytes")
	}
	f := busFrame(109, "OpenBSD ENC")
	var order binary.ByteOrder = binary.LittleEndian
	if order.Uint32(data[:4])&0xffff0000 != 0 {
		order = binary.BigEndian
	}
	af := order.Uint32(data[:4])
	f.Fields["af"] = strconv.Itoa(int(af))
	f.Fields["spi"] = fmt.Sprintf("0x%08x", binary.BigEndian.Uint32(data[4:8]))
	f.Fields["flags"] = fmt.Sprintf("0x%08x", order.Uint32(data[8:12]))
	var next gopacket.Decoder
	var name string
	switch af {
	case 2:
		next, name = layers.LayerTypeIPv4, "IPv4"
	case 24, 28, 30: // AF_INET6 on NetBSD/OpenBSD, FreeBSD, Darwin
		next, name = layers.LayerTypeIPv6, "IPv6"
	}
	return finishWANFrame(data, 12, len(data), f, p, next, name)
}

// DLT_EPON: the captured preamble is 8, 7 or 6 bytes depending on where the
// start-of-packet delimiter fell, followed by an Ethernet frame.
func decodeEPON(data []byte, p gopacket.PacketBuilder) error {
	offset := -1
	switch {
	case len(data) >= 4 && binary.BigEndian.Uint32(data) == 0x5555d555:
		offset = 2
	case len(data) >= 3 && data[0] == 0x55 && data[1] == 0xd5 && data[2] == 0x55:
		offset = 1
	case len(data) >= 2 && data[0] == 0xd5 && data[1] == 0x55:
		offset = 0
	}
	if offset < 0 {
		return badLink("EPON preamble has no start-of-packet delimiter")
	}
	if len(data) < 6+offset {
		p.SetTruncated()
		return badLink("EPON preamble truncated")
	}
	f := busFrame(259, "EPON")
	llid := binary.BigEndian.Uint16(data[3+offset:])
	f.Fields["llid"] = strconv.Itoa(int(llid & 0x7fff))
	f.Fields["broadcast"] = strconv.FormatBool(llid&0x8000 != 0)
	f.Fields["crc8"] = fmt.Sprintf("0x%02x", data[5+offset])
	if security := data[2+offset]; security != 0x55 {
		f.Fields["dpoe_security"] = fmt.Sprintf("0x%02x", security)
		if security&0x02 != 0 {
			f.Qualifications = append(f.Qualifications, "payload-encrypted")
			return finishWANFrame(data, 6+offset, len(data), f, p, nil, "")
		}
	}
	return finishWANFrame(data, 6+offset, len(data), f, p, layers.LayerTypeEthernet, "Ethernet")
}

// DLT_GPF_T/DLT_GPF_F: ITU-T G.7041 GFP. Transparent-mapped client data
// spans frames and stays opaque.
func decodeGFP(data []byte, p gopacket.PacketBuilder, kind uint32) error {
	if len(data) < 4 {
		p.SetTruncated()
		return badLink("GFP core header shorter than 4 bytes")
	}
	f := busFrame(kind, "GFP-F")
	if kind == 170 {
		f.Protocol = "GFP-T"
	}
	pli := int(binary.BigEndian.Uint16(data))
	f.Fields["pli"] = strconv.Itoa(pli)
	if pli < 4 {
		f.Fields["frame"] = "control"
		if pli == 0 {
			f.Fields["frame"] = "idle"
		}
		return finishWANFrame(data, len(data), len(data), f, p, nil, "")
	}
	if len(data) < 8 {
		p.SetTruncated()
		return badLink("GFP payload header shorter than 4 bytes")
	}
	pti, pfi, exi, upi := data[4]>>5, data[4]>>4&1, data[4]&15, data[5]
	f.Fields["pti"], f.Fields["exi"], f.Fields["upi"] = strconv.Itoa(int(pti)), strconv.Itoa(int(exi)), strconv.Itoa(int(upi))
	header, payload := 8, pli-4
	if exi == 1 { // linear extension header
		header, payload = 12, max(payload-4, 0)
	}
	if pfi == 1 {
		f.Fields["pfcs"] = "present"
		payload = max(payload-4, 0)
	}
	if header > len(data) {
		p.SetTruncated()
		return badLink("GFP extension header truncated")
	}
	var next gopacket.Decoder
	var name string
	if pti == 0 || pti == 5 { // client data, management communications
		switch upi {
		case 1:
			next, name = layers.LayerTypeEthernet, "Ethernet"
		case 2:
			next, name = layers.LayerTypePPP, "PPP"
		case 13, 14:
			next, name = layers.LayerTypeMPLS, "MPLS"
		case 16:
			next, name = layers.LayerTypeIPv4, "IPv4"
		case 17:
			next, name = layers.LayerTypeIPv6, "IPv6"
		}
	}
	return finishWANFrame(data, header, header+payload, f, p, next, name)
}

// DLT_AX25_KISS: a KISS command byte (port in the high nibble). Data frames,
// with or without an ACK identifier, carry AX.25; the rest set TNC parameters.
func decodeKISS(data []byte, p gopacket.PacketBuilder) error {
	if len(data) == 0 {
		return badLink("empty KISS frame")
	}
	command, port := data[0]&15, data[0]>>4
	start := 1
	switch command {
	case 0, 12:
		if command == 12 {
			if len(data) < 3 {
				p.SetTruncated()
				return badLink("KISS ACK identifier truncated")
			}
			start = 3
		}
		f := busFrame(3, "AX.25")
		f.Fields["kiss_port"], f.Fields["kiss_command"] = strconv.Itoa(int(port)), strconv.Itoa(int(command))
		return decodeAX25From(data, start, f, p)
	}
	f := busFrame(202, "KISS")
	f.Fields["kiss_port"], f.Fields["kiss_command"] = strconv.Itoa(int(port)), strconv.Itoa(int(command))
	return finishWANFrame(data, len(data), len(data), f, p, nil, "")
}

// DLT_EBHSCR: a 32-byte header; major number 0x50 carries an Ethernet frame,
// with an FCS unless the major header says it was stripped.
func decodeEBHSCR(data []byte, p gopacket.PacketBuilder) error {
	if len(data) < 32 {
		p.SetTruncated()
		return badLink("EBHSCR header shorter than 32 bytes")
	}
	f := busFrame(279, "EBHSCR")
	major := data[0]
	f.Fields["major"] = fmt.Sprintf("0x%02x", major)
	f.Fields["channel"] = strconv.Itoa(int(data[1] & 0x1c >> 2))
	f.Fields["status"] = fmt.Sprintf("0x%03x", binary.BigEndian.Uint16(data[2:4])&0x0fff)
	if major != 0x50 || len(data) == 32 {
		return finishWANFrame(data, 32, len(data), f, p, nil, "")
	}
	end := len(data)
	if binary.BigEndian.Uint64(data[24:32])&0x0000000400000000 == 0 && end-32 >= 4 {
		end -= 4
	}
	return finishWANFrame(data, 32, end, f, p, layers.LayerTypeEthernet, "Ethernet")
}

// DLT_JUNIPER_FRELAY: "MGC" magic, flags, optional extension TLVs, then a
// Frame Relay frame, or a protocol number when the L2 header was stripped.
func decodeJuniperFrameRelay(data []byte, p gopacket.PacketBuilder) error {
	if len(data) < 4 || data[0] != 'M' || data[1] != 'G' || data[2] != 'C' {
		return badLink("Juniper header has no MGC magic")
	}
	f := busFrame(180, "Juniper Frame Relay")
	flags := data[3]
	f.Fields["direction"] = "out"
	if flags&1 != 0 {
		f.Fields["direction"] = "in"
	}
	header := 4
	if flags&0x80 != 0 {
		if len(data) < 6 {
			p.SetTruncated()
			return badLink("Juniper extension length truncated")
		}
		header = 6 + int(binary.BigEndian.Uint16(data[4:6]))
	}
	if flags&0x02 == 0 {
		if header > len(data) {
			p.SetTruncated()
			return badLink("Juniper extensions exceed frame")
		}
		return decodeFrameRelayFrom(data, header, f, p)
	}
	if header+4 > len(data) {
		p.SetTruncated()
		return badLink("Juniper protocol field truncated")
	}
	proto := binary.LittleEndian.Uint32(data[header:])
	f.Fields["proto"] = strconv.Itoa(int(proto))
	var next gopacket.Decoder
	var name string
	switch proto {
	case 2:
		next, name = layers.LayerTypeIPv4, "IPv4"
	case 6:
		next, name = layers.LayerTypeIPv6, "IPv6"
	}
	return finishWANFrame(data, header+4, len(data), f, p, next, name)
}

// Frame Relay NLPIDs that identify RFC 2427 encapsulation (Wireshark's
// fr.osinl, osinl.incl and fr.nlpid tables).
func frKnownNLPID(nlpid byte) bool {
	switch nlpid {
	case 0x08, 0x09, 0x80, 0x81, 0x82, 0x83, 0x8e, 0xb0, 0xb1, 0xcc, 0xcf:
		return true
	}
	return false
}

// decodeFrameRelayFrom decodes the Q.922 frame at data[start:] as Wireshark's
// FRF 3.2/Cisco default does: RFC 2427 (control + NLPID), Cisco
// encapsulation (an Ethertype), or bridged Ethernet without a SNAP header.
func decodeFrameRelayFrom(data []byte, start int, f *linkaudit.LinkFrame, p gopacket.PacketBuilder) error {
	offset := start
	if offset >= len(data) {
		p.SetTruncated()
		return badLink("Frame Relay address missing")
	}
	dlci := 0
	if data[offset]&1 != 0 {
		f.Qualifications = append(f.Qualifications, "one-octet-address")
		offset++
	} else {
		if len(data)-offset < 2 {
			p.SetTruncated()
			return badLink("Frame Relay address truncated")
		}
		dlci = int(data[offset]>>2)<<4 | int(data[offset+1]>>4)
		f.Fields["fecn"], f.Fields["becn"], f.Fields["de"] = strconv.FormatBool(data[offset+1]&8 != 0), strconv.FormatBool(data[offset+1]&4 != 0), strconv.FormatBool(data[offset+1]&2 != 0)
		offset += 2
		if data[offset-1]&1 == 0 {
			if offset >= len(data) {
				p.SetTruncated()
				return badLink("Frame Relay address truncated")
			}
			if data[offset]&1 == 0 {
				dlci = dlci<<7 | int(data[offset]>>1)
				offset++
				for offset < len(data) && data[offset]&1 == 0 && offset-start < 8 {
					offset++
				}
				if offset >= len(data) || data[offset]&1 == 0 {
					return badLink("Frame Relay address has no final octet")
				}
			}
			if data[offset]&2 == 0 {
				dlci = dlci<<6 | int(data[offset]>>2)
			}
			offset++
		}
	}
	f.Fields["dlci"] = strconv.Itoa(dlci)
	if offset >= len(data) {
		return finishWANFrame(data, offset, len(data), f, p, nil, "")
	}
	control := data[offset]
	rfc2427 := control == 0x03
	if !rfc2427 {
		if dlci == 0 || control == 0xaf { // LAPF signalling, XID
			return finishWANFrame(data, offset, len(data), f, p, nil, "")
		}
		if offset+2 <= len(data) {
			if next, name := etherTypeNext(binary.BigEndian.Uint16(data[offset:])); next != nil {
				f.Fields["encapsulation"] = "cisco"
				return finishWANFrame(data, offset+2, len(data), f, p, next, name)
			}
			n := offset
			if data[n] == 0 {
				n++
			}
			if n < len(data) {
				if data[n]&3 == 3 {
					n++
				} else {
					n += 2
				}
			}
			rfc2427 = n < len(data) && frKnownNLPID(data[n])
		}
	}
	if !rfc2427 {
		if offset+14 <= len(data) {
			if t := binary.BigEndian.Uint16(data[offset+12:]); t <= 1500 || layers.EthernetType(t).LayerType() != gopacket.LayerTypeZero {
				f.Fields["encapsulation"] = "bridged-ethernet"
				return finishWANFrame(data, offset, len(data), f, p, layers.LayerTypeEthernet, "Ethernet")
			}
		}
		return finishWANFrame(data, offset, len(data), f, p, nil, "")
	}
	f.Fields["encapsulation"] = "rfc2427"
	f.Fields["control"] = fmt.Sprintf("0x%02x", control)
	if control&3 == 3 {
		offset++
	} else {
		offset += 2
	}
	if offset < len(data) && data[offset] == 0 { // padding before the NLPID
		offset++
	}
	if offset >= len(data) {
		return finishWANFrame(data, len(data), len(data), f, p, nil, "")
	}
	nlpid := data[offset]
	f.Fields["nlpid"] = fmt.Sprintf("0x%02x", nlpid)
	switch nlpid {
	case 0xcc:
		return finishWANFrame(data, offset+1, len(data), f, p, layers.LayerTypeIPv4, "IPv4")
	case 0x8e:
		return finishWANFrame(data, offset+1, len(data), f, p, layers.LayerTypeIPv6, "IPv6")
	case 0xcf:
		return finishWANFrame(data, offset+1, len(data), f, p, layers.LayerTypePPP, "PPP")
	case 0x80:
		// SNAP payloads are decoded for I frames and plain UI frames only.
		if offset+6 > len(data) || !(control&1 == 0 || control == 0x03) {
			return finishWANFrame(data, offset, len(data), f, p, nil, "")
		}
		oui := uint32(data[offset+1])<<16 | uint32(data[offset+2])<<8 | uint32(data[offset+3])
		pid := binary.BigEndian.Uint16(data[offset+4:])
		f.Fields["oui"], f.Fields["pid"] = fmt.Sprintf("%06x", oui), fmt.Sprintf("0x%04x", pid)
		var next gopacket.Decoder
		var name string
		switch {
		case oui == 0:
			next, name = etherTypeNext(pid)
		case oui == 0x0080c2 && (pid == 0x0001 || pid == 0x0007): // bridged 802.3 with/without FCS
			next, name = layers.LayerTypeEthernet, "Ethernet"
		}
		return finishWANFrame(data, offset+6, len(data), f, p, next, name)
	}
	// OSI protocols treat the NLPID as part of their PDU.
	return finishWANFrame(data, offset, len(data), f, p, nil, "")
}
