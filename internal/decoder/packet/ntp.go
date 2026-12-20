/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package packet

import (
	"encoding/binary"
	"errors"
	"strings"

	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/types"
)

const ntpMinimumRecordSize = 48

func init() {
	// gopacket rejects NTP payloads shorter than 48 bytes and marks the packet
	// truncated. Real scanners and NTP mode 6/7 probes send shorter complete
	// datagrams; keep those as NTP evidence instead of a decode failure.
	gopacket.OverrideLayerType(int(layers.LayerTypeNTP), gopacket.LayerTypeMetadata{
		Name:    "NTP",
		Decoder: gopacket.DecodeFunc(decodeNTPAllowShort),
	})
}

func decodeNTPAllowShort(data []byte, p gopacket.PacketBuilder) error {
	ntp := &layers.NTP{}
	if len(data) >= ntpMinimumRecordSize {
		if err := ntp.DecodeFromBytes(data, p); err != nil {
			return err
		}
	} else if err := decodeShortNTP(ntp, data); err != nil {
		return err
	}
	p.AddLayer(ntp)
	p.SetApplicationLayer(ntp)
	return nil
}

func decodeShortNTP(ntp *layers.NTP, data []byte) error {
	if len(data) == 0 {
		return errors.New("NTP packet too short")
	}
	ntp.BaseLayer = layers.BaseLayer{Contents: data}
	first := data[0]
	ntp.LeapIndicator = layers.NTPLeapIndicator((first & 0xC0) >> 6)
	ntp.Version = layers.NTPVersion((first & 0x38) >> 3)
	ntp.Mode = layers.NTPMode(first & 0x07)
	if len(data) > 1 {
		ntp.Stratum = layers.NTPStratum(data[1])
	}
	if len(data) > 2 {
		ntp.Poll = layers.NTPLog2Seconds(data[2])
	}
	if len(data) > 3 {
		ntp.Precision = layers.NTPLog2Seconds(data[3])
	}
	if len(data) >= 8 {
		ntp.RootDelay = layers.NTPFixed16Seconds(binary.BigEndian.Uint32(data[4:8]))
	}
	if len(data) > 8 {
		ntp.ExtensionBytes = append([]byte(nil), data[8:]...)
	}
	return nil
}

// ntpModeNames maps NTP mode values to names
var ntpModeNames = map[layers.NTPMode]string{
	0: "Reserved",
	1: "Symmetric Active",
	2: "Symmetric Passive",
	3: "Client",
	4: "Server",
	5: "Broadcast",
	6: "Control",
	7: "Private",
}

var ntpDecoder = newGoPacketDecoder(
	types.Type_NC_NTP,
	layers.LayerTypeNTP,
	"The Network Time Protocol is a networking protocol for clock synchronization between computer systems over packet-switched, variable-latency data networks",
	func(layer gopacket.Layer, timestamp int64) proto.Message {
		if ntp, ok := layer.(*layers.NTP); ok {
			// Get mode name
			modeName := ntpModeNames[ntp.Mode]
			if modeName == "" {
				modeName = "Unknown"
			}

			// Mode 6 is control message (ntpq, ntpdc)
			isControlMessage := ntp.Mode == 6

			// Mode 7 is private/implementation-specific (monlist amplification attack)
			isPrivateMode := ntp.Mode == 7

			// Stratum 0 is KoD (Kiss of Death) or unspecified
			isKissOfDeath := ntp.Stratum == 0

			// For stratum 0-1, ReferenceID is ASCII string
			var refIDStr strings.Builder
			if ntp.Stratum <= 1 {
				refBytes := make([]byte, 4)
				binary.BigEndian.PutUint32(refBytes, uint32(ntp.ReferenceID))
				// Filter out null bytes
				for _, b := range refBytes {
					if b >= 32 && b < 127 {
						refIDStr.WriteString(string(b))
					}
				}
			}

			return &types.NTP{
				Timestamp:          timestamp,
				LeapIndicator:      int32(ntp.LeapIndicator),
				Version:            int32(ntp.Version),
				Mode:               int32(ntp.Mode),
				Stratum:            int32(ntp.Stratum),
				Poll:               int32(ntp.Poll),
				Precision:          int32(ntp.Precision),
				RootDelay:          uint32(ntp.RootDelay),
				RootDispersion:     uint32(ntp.RootDispersion),
				ReferenceID:        uint32(ntp.ReferenceID),
				ReferenceTimestamp: uint64(ntp.ReferenceTimestamp),
				OriginTimestamp:    uint64(ntp.OriginTimestamp),
				ReceiveTimestamp:   uint64(ntp.ReceiveTimestamp),
				TransmitTimestamp:  uint64(ntp.TransmitTimestamp),
				ExtensionBytes:     ntp.ExtensionBytes,
				ModeName:           modeName,
				IsControlMessage:   isControlMessage,
				IsPrivateMode:      isPrivateMode,
				IsKissOfDeath:      isKissOfDeath,
				ReferenceIDStr:     refIDStr.String(),
			}
		}

		return nil
	},
)
