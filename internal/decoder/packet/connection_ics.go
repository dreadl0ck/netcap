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
	"math/bits"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/decoder/stream/modbus"
	"github.com/dreadl0ck/netcap/types"
)

const maxModbusADU = 6 + 254

var errICSState = errors.New("invalid stored ICS tracker")

// icsTracker holds bounded per-connection ICS/OT state. Function codes use a
// 256-bit set; each TCP direction keeps at most one incomplete Modbus ADU.
type icsTracker struct {
	dirs      [2]icsDirection
	functions [4]uint64
	req       uint64
	resp      uint64
	write     uint64
	exception uint64
	minAddr   uint32
	maxAddr   uint32
	haveAddr  bool
	observed  bool
}

type icsDirection struct {
	buf      []byte
	next     uint32
	seen     bool
	resuming bool
	stopped  bool
}

func trackICS(conn *connection, p gopacket.Packet) {
	tcp, ok := p.TransportLayer().(*layers.TCP)
	if !ok {
		return
	}
	payload := tcp.LayerPayload()
	if len(payload) == 0 {
		return
	}
	if conn.ics == nil {
		conn.ics = &icsTracker{}
	}
	side := 1
	if fromClient(conn, p) {
		side = 0
	}
	seq := tcp.Seq
	if tcp.SYN {
		seq++
	}
	role := modbus.RoleFromPorts(uint16(tcp.SrcPort), uint16(tcp.DstPort), side == 0)
	midstream := conn.Lifecycle != nil && !conn.Lifecycle.SYNObserved && !conn.Lifecycle.SYNACKObserved
	conn.ics.dirs[side].feed(seq, payload, role, midstream, conn.ics.observe)
	conn.publishICS()
}

func (d *icsDirection) feed(seq uint32, payload []byte, role string, midstream bool, observe func(modbus.TCPSummary)) {
	if d.stopped {
		return
	}
	if !d.seen {
		d.seen, d.next = true, seq
		d.resuming = midstream
	}
	payload, seq = d.advance(seq, payload)
	if len(payload) == 0 {
		return
	}
	if seq != d.next {
		d.buf = d.buf[:0]
		d.resuming = true
		d.next = seq
	}
	d.buf = append(d.buf, payload...)
	d.next += uint32(len(payload))
	d.consume(role, observe)
}

func (d *icsDirection) advance(seq uint32, payload []byte) ([]byte, uint32) {
	end := seq + uint32(len(payload))
	if int32(end-d.next) <= 0 {
		return nil, d.next
	}
	if int32(seq-d.next) < 0 {
		skip := d.next - seq
		if skip >= uint32(len(payload)) {
			return nil, d.next
		}
		return payload[skip:], d.next
	}
	return payload, seq
}

func (d *icsDirection) consume(role string, observe func(modbus.TCPSummary)) {
	for len(d.buf) > 0 && !d.stopped {
		need, ok := modbus.InspectTCPHeader(d.buf)
		if !ok {
			d.stop()
			return
		}
		if need == 0 || len(d.buf) < need {
			if len(d.buf) > maxModbusADU {
				d.stop()
			}
			return
		}
		sum, consumed, valid := modbus.SummarizeTCP(d.buf, role)
		if consumed == 0 {
			return
		}
		if d.resuming && !valid {
			d.stop()
			return
		}
		d.resuming = false
		if valid {
			observe(sum)
		}
		d.buf = d.buf[consumed:]
	}
}

func (d *icsDirection) stop() {
	d.stopped = true
	d.buf = nil
}

func (t *icsTracker) observe(sum modbus.TCPSummary) {
	t.observed = true
	t.functions[sum.FunctionCode/64] |= 1 << (sum.FunctionCode % 64)
	if sum.Request {
		t.req++
	}
	if sum.Response {
		t.resp++
	}
	if sum.Write {
		t.write++
	}
	if sum.Exception {
		t.exception++
	}
	if !sum.HasAddress {
		return
	}
	if !t.haveAddr {
		t.haveAddr, t.minAddr, t.maxAddr = true, sum.MinAddress, sum.MaxAddress
		return
	}
	if sum.MinAddress < t.minAddr {
		t.minAddr = sum.MinAddress
	}
	if sum.MaxAddress > t.maxAddr {
		t.maxAddr = sum.MaxAddress
	}
}

func (t *icsTracker) uniqueFunctions() uint32 {
	var n uint32
	for _, word := range t.functions {
		n += uint32(bits.OnesCount64(word))
	}
	return n
}

func (t *icsTracker) snapshot() *types.ConnectionModbus {
	if t == nil || !t.observed {
		return nil
	}
	out := &types.ConnectionModbus{
		RequestCount:        t.req,
		ResponseCount:       t.resp,
		WriteCount:          t.write,
		ExceptionCount:      t.exception,
		UniqueFunctionCodes: t.uniqueFunctions(),
	}
	if t.req > 0 {
		out.WriteRatio = float64(t.write) / float64(t.req)
	}
	if t.haveAddr && t.maxAddr >= t.minAddr {
		out.RegisterSpan = t.maxAddr - t.minAddr
	}
	return out
}

func (conn *connection) publishICS() {
	modbusSummary := conn.ics.snapshot()
	if modbusSummary == nil {
		conn.ICS = nil
		return
	}
	conn.ICS = &types.ConnectionICS{Modbus: modbusSummary}
}

func swapICS(conn *connection) {
	if conn.ics == nil {
		return
	}
	conn.ics.dirs[0], conn.ics.dirs[1] = conn.ics.dirs[1], conn.ics.dirs[0]
}

func marshalICS(t *icsTracker) []byte {
	if t == nil {
		return nil
	}
	out := make([]byte, 0, 64+len(t.dirs[0].buf)+len(t.dirs[1].buf))
	var flags byte
	if t.observed {
		flags |= 1
	}
	if t.haveAddr {
		flags |= 2
	}
	out = append(out, flags)
	out = binary.LittleEndian.AppendUint64(out, t.req)
	out = binary.LittleEndian.AppendUint64(out, t.resp)
	out = binary.LittleEndian.AppendUint64(out, t.write)
	out = binary.LittleEndian.AppendUint64(out, t.exception)
	for _, word := range t.functions {
		out = binary.LittleEndian.AppendUint64(out, word)
	}
	out = binary.LittleEndian.AppendUint32(out, t.minAddr)
	out = binary.LittleEndian.AppendUint32(out, t.maxAddr)
	for i := range t.dirs {
		out = appendICSDirection(out, t.dirs[i])
	}
	return out
}

func appendICSDirection(out []byte, d icsDirection) []byte {
	var flags byte
	if d.seen {
		flags |= 1
	}
	if d.resuming {
		flags |= 2
	}
	if d.stopped {
		flags |= 4
	}
	out = append(out, flags)
	out = binary.LittleEndian.AppendUint32(out, d.next)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(d.buf)))
	return append(out, d.buf...)
}

func unmarshalICS(b []byte) (*icsTracker, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if len(b) < 1+8*8+8 {
		return nil, errICSState
	}
	t := &icsTracker{observed: b[0]&1 != 0, haveAddr: b[0]&2 != 0}
	b = b[1:]
	t.req = binary.LittleEndian.Uint64(b)
	t.resp = binary.LittleEndian.Uint64(b[8:])
	t.write = binary.LittleEndian.Uint64(b[16:])
	t.exception = binary.LittleEndian.Uint64(b[24:])
	b = b[32:]
	for i := range t.functions {
		t.functions[i] = binary.LittleEndian.Uint64(b)
		b = b[8:]
	}
	t.minAddr = binary.LittleEndian.Uint32(b)
	t.maxAddr = binary.LittleEndian.Uint32(b[4:])
	b = b[8:]
	for i := range t.dirs {
		dir, rest, err := unmarshalICSDirection(b)
		if err != nil {
			return nil, err
		}
		t.dirs[i], b = dir, rest
	}
	if len(b) != 0 {
		return nil, errICSState
	}
	return t, nil
}

func unmarshalICSDirection(b []byte) (icsDirection, []byte, error) {
	if len(b) < 7 {
		return icsDirection{}, nil, errICSState
	}
	d := icsDirection{seen: b[0]&1 != 0, resuming: b[0]&2 != 0, stopped: b[0]&4 != 0, next: binary.LittleEndian.Uint32(b[1:])}
	n := int(binary.LittleEndian.Uint16(b[5:]))
	b = b[7:]
	if n > maxModbusADU || len(b) < n {
		return icsDirection{}, nil, errICSState
	}
	if n > 0 {
		d.buf = append([]byte(nil), b[:n]...)
	}
	return d, b[n:], nil
}
