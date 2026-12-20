package packet

import (
	"encoding/binary"

	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

var enipDatagramDecoder = newPacketDecoder(types.Type_NC_ENIP, "ENIP", "EtherNet/IP discovery encapsulation over UDP", nil, decodeENIPDatagram, nil)

func decodeENIPDatagram(p gopacket.Packet) proto.Message {
	u, ok := p.TransportLayer().(*layers.UDP)
	if !ok || (u.SrcPort != 44818 && u.DstPort != 44818) || len(u.Payload) < 24 {
		return nil
	}
	wire := u.Payload
	command := binary.LittleEndian.Uint16(wire)
	length := binary.LittleEndian.Uint16(wire[2:])
	if int(length) != len(wire)-24 || binary.LittleEndian.Uint32(wire[20:]) != 0 {
		return nil
	}
	switch command {
	case 0x0004, 0x0063, 0x0064: // List services, identity and interfaces.
	default:
		return nil
	}
	return &types.ENIP{Timestamp: p.Metadata().Timestamp.UnixNano(), Command: uint32(command), Length: uint32(length), Status: binary.LittleEndian.Uint32(wire[8:])}
}
