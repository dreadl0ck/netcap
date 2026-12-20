/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package packet

import (
	"encoding/binary"
	"errors"

	"github.com/dreadl0ck/tlsx"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/decoder/tlshello"
)

// maxTLSRecord is the largest TLSPlaintext fragment (RFC 8446 §5.1).
const maxTLSRecord = 1 << 14

// helloAssembly holds a connection's first ClientHello record while it spans
// TCP segments. Hellos with post-quantum key shares (~1.8 KB) always do.
type helloAssembly struct {
	buf                  []byte
	next                 uint32 // sequence number of the next expected byte
	senderIP, senderPort string
	started              int64 // timestamp of the first segment
}

// hostHelloCredit carries a reassembled hello to the sender's Host, which only
// parses hellos carried in one segment.
type hostHelloCredit struct{ addr, ja4, sni string }

// clientHelloRecordLen checks that b starts a TLS record carrying a ClientHello
// and returns the length of the record header plus the handshake message, or 0
// while fewer than 9 bytes are known.
func clientHelloRecordLen(b []byte) (int, bool) {
	switch {
	case len(b) == 0 || b[0] != 22:
		return 0, false
	case len(b) > 1 && b[1] != 3:
		return 0, false
	case len(b) > 5 && b[5] != 1:
		return 0, false
	case len(b) < 9:
		return 0, true
	}
	record := int(b[3])<<8 | int(b[4])
	handshake := int(b[6])<<16 | int(b[7])<<8 | int(b[8])
	// A hello fragmented over several records is left to the stream decoder.
	if handshake+4 > record || record > maxTLSRecord {
		return 0, false
	}
	return 9 + handshake, true
}

// segmentClientHello parses a ClientHello carried whole by one TCP payload.
// tlsx accepts a hello cut after its compression methods and parses bytes past
// the handshake message, so the record length bounds the input.
func segmentClientHello(payload []byte) *tlsx.ClientHello {
	need, ok := clientHelloRecordLen(payload)
	if !ok || need == 0 || len(payload) < need {
		return nil
	}
	var hello tlsx.ClientHello
	if hello.Unmarshal(payload[:need]) != nil {
		return nil
	}
	return &hello
}

func packetClientHello(p gopacket.Packet) *tlsx.ClientHello {
	if tcp, ok := p.TransportLayer().(*layers.TCP); ok {
		return segmentClientHello(tcp.LayerPayload())
	}
	return nil
}

// trackClientHello sets Ja4 and Sni from the connection's first ClientHello and
// returns the time of its first segment. A hello split across segments is
// reassembled from the sender's in-order segments, up to one TLS record; a gap,
// reset or close abandons it rather than guessing.
func trackClientHello(conn *connection, p gopacket.Packet) (int64, bool) {
	if conn.helloDone {
		return 0, false
	}
	tcp, ok := p.TransportLayer().(*layers.TCP)
	nl := p.NetworkLayer()
	if !ok || nl == nil {
		return 0, false
	}
	if tcp.RST {
		conn.hello = nil
		return 0, false
	}
	payload := tcp.LayerPayload()
	seq := tcp.Seq
	if tcp.SYN {
		seq++ // data in a SYN (TCP Fast Open) follows the SYN's sequence number
	}
	sender := func() (string, string) {
		return nl.NetworkFlow().Src().String(), connectionPort(tcp.TransportFlow().Src())
	}
	if a := conn.hello; a != nil {
		if src, sport := sender(); a.senderIP != src || a.senderPort != sport {
			return 0, false
		}
		record, keep := a.add(seq, payload, tcp.FIN)
		if !keep {
			conn.hello = nil
		}
		if record == nil {
			return 0, false
		}
		hello := segmentClientHello(record)
		if hello == nil {
			return 0, false
		}
		conn.setClientHello(hello)
		conn.helloCredit = &hostHelloCredit{addr: a.senderIP, ja4: conn.Ja4, sni: hello.SNI}
		return a.started, true
	}
	need, ok := clientHelloRecordLen(payload)
	if !ok {
		return 0, false
	}
	at := p.Metadata().Timestamp.UnixNano()
	if need > 0 && len(payload) >= need {
		hello := segmentClientHello(payload)
		if hello == nil {
			return 0, false
		}
		conn.setClientHello(hello)
		return at, true
	}
	if !tcp.FIN {
		src, sport := sender()
		conn.hello = &helloAssembly{buf: append([]byte(nil), payload...), next: seq + uint32(len(payload)), senderIP: src, senderPort: sport, started: at}
	}
	return 0, false
}

func (conn *connection) setClientHello(hello *tlsx.ClientHello) {
	conn.helloDone = true
	conn.Ja4 = tlshello.JA4(hello)
	if hello.SNI != "" {
		conn.sni = hello.SNI
	}
	noteClientHelloSummary(conn, hello)
}

// add appends the next in-order segment and returns the complete record once
// it is buffered; keep is false when the assembly must be abandoned or is done.
func (a *helloAssembly) add(seq uint32, payload []byte, fin bool) (record []byte, keep bool) {
	if len(payload) == 0 {
		return nil, !fin
	}
	if int32(seq-a.next) > 0 {
		return nil, false // a gap: the missing bytes are never guessed
	}
	end := seq + uint32(len(payload))
	if int32(end-a.next) > 0 {
		a.buf = append(a.buf, payload[a.next-seq:]...)
		a.next = end
	}
	need, ok := clientHelloRecordLen(a.buf)
	switch {
	case !ok:
		return nil, false
	case need > 0 && len(a.buf) >= need:
		return a.buf[:need], false
	}
	return nil, !fin
}

// takeHelloCredit returns and clears a pending Host credit; call it under the
// connection lock and apply the credit after releasing it.
func (conn *connection) takeHelloCredit() *hostHelloCredit {
	credit := conn.helloCredit
	conn.helloCredit = nil
	return credit
}

var errHelloState = errors.New("invalid stored ClientHello assembly")

// marshalHelloAssembly encodes an assembly as started, next, the sender's
// address and port, then the buffered bytes; nil encodes as nothing.
func marshalHelloAssembly(a *helloAssembly) []byte {
	if a == nil {
		return nil
	}
	out := make([]byte, 0, 14+len(a.senderIP)+len(a.senderPort)+len(a.buf))
	out = binary.LittleEndian.AppendUint64(out, uint64(a.started))
	out = binary.LittleEndian.AppendUint32(out, a.next)
	out = append(out, byte(len(a.senderIP)))
	out = append(out, a.senderIP...)
	out = append(out, byte(len(a.senderPort)))
	out = append(out, a.senderPort...)
	return append(out, a.buf...)
}

func unmarshalHelloAssembly(b []byte) (*helloAssembly, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if len(b) < 13 {
		return nil, errHelloState
	}
	a := &helloAssembly{started: int64(binary.LittleEndian.Uint64(b)), next: binary.LittleEndian.Uint32(b[8:])}
	b = b[12:]
	for _, field := range []*string{&a.senderIP, &a.senderPort} {
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			return nil, errHelloState
		}
		*field, b = string(b[1:1+int(b[0])]), b[1+int(b[0]):]
	}
	if len(b) == 0 || len(b) > 9+maxTLSRecord {
		return nil, errHelloState
	}
	a.buf = b // the caller's copy of the stored bytes
	return a, nil
}
