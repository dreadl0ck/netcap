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

package modbus

// TCPSummary is the causal evidence one complete Modbus TCP ADU contributes
// to a Connection snapshot. Addresses are the inclusive coil/register range.
type TCPSummary struct {
	FunctionCode uint8
	Exception    bool
	Request      bool
	Response     bool
	Write        bool
	HasAddress   bool
	MinAddress   uint32
	MaxAddress   uint32
}

const modbusTCPPort = 502

// WriteFunction reports whether code is a Modbus write request function.
// FC 5, 6, 15, 16, 22 and 23 match the Connection summary contract.
func WriteFunction(code uint8) bool {
	switch code {
	case FuncWriteSingleCoil, FuncWriteSingleRegister, FuncWriteMultipleCoils,
		FuncWriteMultipleRegisters, FuncMaskWriteRegister, FuncReadWriteMultipleRegisters:
		return true
	}
	return false
}

// RoleFromPorts classifies a Modbus TCP ADU from the well-known server port.
// Midstream captures may reverse Connection client/server, so port 502 wins
// whenever exactly one endpoint uses it.
func RoleFromPorts(srcPort, dstPort uint16, fromClient bool) string {
	switch {
	case dstPort == modbusTCPPort && srcPort != modbusTCPPort:
		return "request"
	case srcPort == modbusTCPPort && dstPort != modbusTCPPort:
		return "response"
	case fromClient:
		return "request"
	default:
		return "response"
	}
}

// InspectTCPHeader reports whether data starts with a plausible MBAP header
// and, once the length field is present, the full ADU size. need is 0 while
// fewer than seven bytes are available.
func InspectTCPHeader(data []byte) (need int, ok bool) {
	if len(data) < mbapHeaderSize {
		return 0, true
	}
	protocolID := uint16(data[2])<<8 | uint16(data[3])
	length := uint16(data[4])<<8 | uint16(data[5])
	if protocolID != modbusProtocolID || length < 2 || length > 254 {
		return 0, false
	}
	return 6 + int(length), true
}

// SummarizeTCP parses one complete Modbus TCP ADU for Connection summaries.
// consumed is 0 while the ADU is incomplete. ok is true only for a valid PDU
// that should update causal counters.
func SummarizeTCP(data []byte, role string) (sum TCPSummary, consumed int, ok bool) {
	need, headerOK := InspectTCPHeader(data)
	if !headerOK {
		return TCPSummary{}, 0, false
	}
	if need == 0 || len(data) < need {
		return TCPSummary{}, 0, false
	}
	msg := parsePDU(data[mbapHeaderSize:need], role)
	if msg.ParseStatus != "valid" {
		return TCPSummary{}, need, false
	}
	sum.FunctionCode = uint8(msg.FunctionCode)
	sum.Exception = msg.Exception
	sum.Request = msg.MessageRole == "request" || (msg.MessageRole == "unknown" && role == "request")
	sum.Response = msg.MessageRole == "response" || (msg.MessageRole == "unknown" && role == "response")
	if !sum.Request && !sum.Response {
		sum.Request = role == "request"
		sum.Response = role == "response"
	}
	sum.Write = sum.Request && WriteFunction(sum.FunctionCode)
	observeSummaryAddresses(&sum, msg.HasAddress, msg.Address, msg.Quantity)
	observeSummaryAddresses(&sum, msg.HasReadAddress, msg.ReadAddress, msg.ReadQuantity)
	observeSummaryAddresses(&sum, msg.HasWriteAddress, msg.WriteAddress, msg.WriteQuantity)
	return sum, need, true
}

func observeSummaryAddresses(sum *TCPSummary, has bool, address, quantity uint32) {
	if !has {
		return
	}
	lo, hi := address, address
	if quantity > 0 {
		if address > ^uint32(0)-(quantity-1) {
			hi = ^uint32(0)
		} else {
			hi = address + quantity - 1
		}
	}
	if hi > 65535 {
		hi = 65535
	}
	if lo > 65535 {
		lo = 65535
	}
	if !sum.HasAddress {
		sum.HasAddress, sum.MinAddress, sum.MaxAddress = true, lo, hi
		return
	}
	if lo < sum.MinAddress {
		sum.MinAddress = lo
	}
	if hi > sum.MaxAddress {
		sum.MaxAddress = hi
	}
}
