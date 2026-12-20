package tls

import (
	"encoding/binary"
	"github.com/dreadl0ck/tlsx"
	"sync/atomic"

	"go.uber.org/zap"

	"github.com/dreadl0ck/netcap/internal/decoder"
	"github.com/dreadl0ck/netcap/internal/decoder/core"
	streamutils "github.com/dreadl0ck/netcap/internal/decoder/stream/utils"
	"github.com/dreadl0ck/netcap/internal/reassembly"
	"github.com/dreadl0ck/netcap/types"
)

// A writer-only decoder: TLS retains its single stream reader and certificate path.
var RecordDecoder = &decoder.AbstractDecoder{
	Name: "TLSRecord", Type: types.Type_NC_TLSRecord,
	Description: "Stream-framed TLS record headers and known-plaintext alerts (no record payloads)",
}

const maxTLSRecordBody = 16384 + 2048
const maxTLSHandshake = 64 * 1024

type tlsRecordFramer struct {
	reader                        *tlsReader
	dir                           reassembly.TCPFlowDirection
	emit                          func(*types.TLSRecord)
	header                        [5]byte
	headerBytes                   int
	prefix                        [6]byte
	prefixBytes                   int
	record                        *types.TLSRecord
	offset, index                 uint64
	stopped, encrypted, plaintext bool
	handshake                     []byte
	handshakeTS                   int64
	certificateLimit              bool
	initialLossUnknown            bool
	pendingCCS                    bool
	handshakeCredit               int64
	fragmentParent                string
	fragmentScope                 string
	fragmentOwned                 bool
	fragmentOrdinal               uint64
	owner                         string
	ownerScope                    string
	ownerLost                     bool
	availableOrdinal              uint64
}

func (h *tlsReader) frameConversation() {
	if h.conversation.Source != nil {
		err := streamutils.WalkSourceTransportRuns(h.conversation, func(c *core.ConversationInfo, note string) error {
			reader := &tlsReader{conversation: c, transportObservation: note}
			reader.frameTransportRun()
			return c.FragmentError
		})
		if err != nil {
			h.conversation.FragmentError = err
		}
		return
	}
	for _, run := range streamutils.TransportRuns(h.conversation) {
		reader := &tlsReader{conversation: run.Conversation, transportObservation: run.Observation}
		reader.frameTransportRun()
		if run.Conversation.FragmentError != nil {
			h.conversation.FragmentError = run.Conversation.FragmentError
			return
		}
	}
}

func (h *tlsReader) frameTransportRun() {
	original := h.conversation
	defer func() {
		if h.conversation.FragmentError != nil {
			original.FragmentError = h.conversation.FragmentError
		}
	}()
	budget := h.conversation.StateBudget
	if err := budget.Reserve(2048); err != nil {
		h.conversation.FragmentError = err
		return
	}
	defer budget.Release(2048)
	c, s := h.conversation.ClientData, h.conversation.ServerData
	if h.conversation.Source != nil {
		prefix := func(source core.FragmentSource) core.DataFragments {
			var data []byte
			err := source.Walk(func(fragment core.DataFragment) bool {
				if d, ok := fragment.(*core.StreamData); ok && (d.DiscardedBytes > 0 || d.SkippedBytes != 0 && (d.SkippedBytes > 0 || len(data) > 0)) {
					return false
				}
				data = append(data, fragment.Raw()[:min(14-len(data), len(fragment.Raw()))]...)
				return len(data) < 14
			})
			if err != nil {
				h.conversation.FragmentError = err
			}
			return core.DataFragments{&core.StreamData{RawData: data}}
		}
		c, s = prefix(h.conversation.ClientSource), prefix(h.conversation.ServerSource)
		if h.conversation.FragmentError != nil {
			return
		}
	} else if c == nil && s == nil {
		for _, d := range h.conversation.Data {
			if d.Direction() == reassembly.TCPDirServerToClient {
				s = append(s, d)
			} else {
				c = append(c, d)
			}
		}
	}
	swapped := helloPrefixType(c) == 2 || helloPrefixType(s) == 1
	if swapped {
		copy := *h.conversation
		copy.ClientIP, copy.ServerIP = copy.ServerIP, copy.ClientIP
		copy.ClientPort, copy.ServerPort = copy.ServerPort, copy.ClientPort
		copy.ClientMAC, copy.ServerMAC = copy.ServerMAC, copy.ClientMAC
		h.conversation = &copy
		c, s = s, c
	}
	write := func(r *types.TLSRecord) {
		if RecordDecoder.Writer == nil {
			return
		}
		if err := RecordDecoder.Writer.Write(r); err != nil {
			tlsLog.Error("writing TLS record", zap.Error(err))
			if h.conversation.FragmentError == nil {
				h.conversation.FragmentError = err
			}
		} else {
			atomic.AddInt64(&RecordDecoder.NumRecordsWritten, 1)
		}
	}
	type framer interface {
		feed([]byte, int64)
		gap(int, int64)
		discard(int64)
		eof()
	}
	clientTLS := &tlsRecordFramer{reader: h, dir: reassembly.TCPDirClientToServer, emit: write}
	serverTLS := &tlsRecordFramer{reader: h, dir: reassembly.TCPDirServerToClient, emit: write}
	defer clientTLS.clearHandshake()
	defer serverTLS.clearHandshake()
	var client, server framer = clientTLS, serverTLS
	if sslv2HelloType(helloPrefix(c)) != 0 {
		frame := &sslv2Framer{reader: h, dir: reassembly.TCPDirClientToServer, tls: clientTLS}
		defer frame.clearBuffer()
		client = frame
	}
	if sslv2HelloType(helloPrefix(s)) != 0 {
		frame := &sslv2Framer{reader: h, dir: reassembly.TCPDirServerToClient, tls: serverTLS}
		defer frame.clearBuffer()
		server = frame
	}
	feed := func(d *core.StreamData, fromServer bool) {
		target, f := clientTLS, client
		if fromServer {
			target, f = serverTLS, server
		}
		parent, scope, owned := streamOwner(d)
		target.fragmentParent, target.fragmentScope, target.fragmentOwned, target.fragmentOrdinal = parent, scope, owned, streamOrdinal(d)
		timestamp := d.CaptureInfo().Timestamp
		if d.Context() != nil {
			timestamp = d.Context().GetCaptureInfo().Timestamp
		}
		if d.SkippedBytes != 0 {
			f.gap(d.SkippedBytes, timestamp.UnixNano())
		}
		if d.DiscardedBytes > 0 {
			f.discard(timestamp.UnixNano())
		}
		f.feed(d.Raw(), timestamp.UnixNano())
	}
	if h.conversation.Source != nil {
		for fragment := range h.conversation.Fragments() {
			if data, ok := fragment.(*core.StreamData); ok {
				feed(data, core.FromServer(fragment) != swapped)
			}
			if h.conversation.FragmentError != nil {
				break
			}
		}
	} else {
		// Merge heads by capture time without ever reordering either TCP direction.
		for len(c) > 0 || len(s) > 0 {
			useClient := len(s) == 0
			if len(c) > 0 && len(s) > 0 {
				useClient = true
				useClient = core.FragmentTime(c[0]) <= core.FragmentTime(s[0])
			}
			if useClient {
				if d, ok := c[0].(*core.StreamData); ok {
					feed(d, false)
				}
				c = c[1:]
			} else {
				if d, ok := s[0].(*core.StreamData); ok {
					feed(d, true)
				}
				s = s[1:]
			}
		}
	}
	client.eof()
	server.eof()
}

func (f *tlsRecordFramer) clearHandshake() {
	f.reader.conversation.StateBudget.Release(f.handshakeCredit)
	f.handshakeCredit = 0
	f.handshake = nil
}

func helloPrefixType(data core.DataFragments) byte {
	prefix := helloPrefix(data)
	if len(prefix) >= 6 && prefix[0] == 22 && prefix[1] == 3 && prefix[2] <= 3 {
		return prefix[5]
	}
	return sslv2HelloType(prefix)
}

func helloPrefix(data core.DataFragments) []byte {
	var prefix []byte
	for _, d := range data {
		if f, ok := d.(*core.StreamData); ok && (f.DiscardedBytes > 0 || f.SkippedBytes != 0 && (f.SkippedBytes > 0 || len(prefix) > 0)) {
			break
		}
		n := min(14-len(prefix), len(d.Raw()))
		prefix = append(prefix, d.Raw()[:n]...)
		if len(prefix) == 14 {
			break
		}
	}
	return prefix
}

func (f *tlsRecordFramer) begin(timestamp int64) {
	c := f.reader.conversation
	r := &types.TLSRecord{Timestamp: timestamp, Flow: c.Ident, CommunityID: c.CommunityID,
		TCPObservation: f.reader.transportObservation,
		Direction:      f.dir.String(), Index: f.index, Offset: f.offset,
		SrcIP: c.ClientIP, DstIP: c.ServerIP, SrcPort: c.ClientPort, DstPort: c.ServerPort}
	if f.dir == reassembly.TCPDirServerToClient {
		r.SrcIP, r.DstIP, r.SrcPort, r.DstPort = c.ServerIP, c.ClientIP, c.ServerPort, c.ClientPort
	}
	f.record = r
	f.owner, f.ownerScope, f.ownerLost, f.availableOrdinal = "", "", false, 0
	f.noteCurrent()
}

func (f *tlsRecordFramer) feed(data []byte, timestamp int64) {
	if f.record != nil {
		f.noteCurrent()
	}
	for len(data) > 0 && !f.stopped && f.reader.conversation.FragmentError == nil {
		if f.record == nil {
			f.begin(timestamp)
		}
		if f.headerBytes < 5 {
			n := copy(f.header[f.headerBytes:], data)
			f.headerBytes += n
			// n comes from copy(), so it is non-negative and bounded by the
			// destination length. G115 cannot see that.
			f.offset += uint64(n) //nolint:gosec
			data = data[n:]
			f.record.ContentType = uint32(f.header[0])
			if f.headerBytes >= 3 {
				f.record.RecordVersion = uint32(binary.BigEndian.Uint16(f.header[1:3]))
			}
			if f.headerBytes < 5 {
				continue
			}
			f.record.HeaderComplete = true
			f.record.Length = uint32(binary.BigEndian.Uint16(f.header[3:5]))
			if f.record.Length > maxTLSRecordBody || f.record.RecordVersion < 0x300 || f.record.RecordVersion > 0x303 {
				f.record.Incomplete = true
				f.finish("invalid_header")
				f.stopped = true
				f.clearHandshake()
				return
			}
		}
		n := min(len(data), int(f.record.Length-f.record.ObservedLength))
		f.prefixBytes += copy(f.prefix[f.prefixBytes:], data[:n])
		if (Decoder.Writer != nil || helloEnabled()) && f.record.ContentType == 22 && !f.encrypted && !f.certificateLimit && (!f.pendingCCS || f.reader.tls13) {
			if len(f.handshake)+n <= maxTLSHandshake {
				if len(f.handshake) == 0 && n > 0 {
					f.handshakeTS = f.record.Timestamp
				}
				var err error
				f.handshake, f.handshakeCredit, err = appendFrameBuffer(f.handshake, f.handshakeCredit, f.reader.conversation.StateBudget, data[:n], maxTLSHandshake)
				if err != nil {
					f.reader.conversation.FragmentError = err
					f.stopped = true
					f.clearHandshake()
					return
				}
			} else {
				f.clearHandshake()
				f.certificateLimit = true
			}
		}
		// Both conversions take n from copy(): non-negative, bounded by the
		// slice length, so neither can wrap. G115 cannot see that.
		f.record.ObservedLength += uint32(n) //nolint:gosec
		f.offset += uint64(n)                //nolint:gosec
		data = data[n:]
		if f.record.ObservedLength != f.record.Length {
			continue
		}
		r := f.record
		status := "complete"
		switch r.ContentType {
		case 20:
			if !f.encrypted && f.reader.tls13 && r.Length == 1 && f.prefix[0] == 1 {
				break
			}
			if !f.encrypted && !f.reader.serverKnown && f.reader.clientOffered13 && r.Length == 1 && f.prefix[0] == 1 {
				f.pendingCCS = true
				f.clearHandshake()
				break
			}
			f.encrypted = true
			f.clearHandshake()
		case 23:
			f.encrypted = true
			f.clearHandshake()
		case 21:
			r.AlertState = "encrypted_or_unknown"
			if f.plaintext && !f.encrypted {
				r.AlertState = "malformed"
				if r.Length == 2 && (f.prefix[0] == 1 || f.prefix[0] == 2) {
					r.PlaintextAlert = true
					r.AlertState = "plaintext"
					r.AlertLevel, r.AlertDescription = uint32(f.prefix[0]), uint32(f.prefix[1])
				}
			}
		case 22:
			if !f.encrypted && r.Offset == 0 && f.prefixBytes == 6 &&
				(f.prefix[0] == 1 || f.prefix[0] == 2) && f.prefix[4] == 3 && f.prefix[5] <= 3 {
				messageLength := int(f.prefix[1])<<16 | int(f.prefix[2])<<8 | int(f.prefix[3])
				f.plaintext = messageLength >= 38 && messageLength+4 <= int(r.Length)
			}
			for len(f.handshake) >= 4 {
				length := int(f.handshake[1])<<16 | int(f.handshake[2])<<8 | int(f.handshake[3])
				if length+4 > maxTLSHandshake {
					f.clearHandshake()
					f.certificateLimit = true
					break
				}
				if length+4 > len(f.handshake) {
					break
				}
				if f.handshake[0] == handshakeTypeCertificate && Decoder.Writer != nil {
					f.reader.parseCertificateMessage(f.handshake[4:4+length], f.handshakeTS, f.dir)
				}
				if f.handshake[0] == handshakeTypeServerHello && f.dir == reassembly.TCPDirServerToClient && length+4 <= 65535 {
					wire := append([]byte{22, 3, 3, byte((length + 4) >> 8), byte(length + 4)}, f.handshake[:length+4]...)
					var hello tlsx.ServerHello
					if hello.Unmarshal(wire) == nil {
						f.reader.tls13 = hello.SupportedVersion == 0x304
						f.reader.serverKnown = true
					}
				}
				if f.handshake[0] == handshakeTypeClientHello && f.dir == reassembly.TCPDirClientToServer && length+4 <= 65535 {
					wire := append([]byte{22, 3, 3, byte((length + 4) >> 8), byte(length + 4)}, f.handshake[:length+4]...)
					var hello tlsx.ClientHello
					if hello.Unmarshal(wire) == nil {
						for _, v := range hello.SupportedVersions {
							if v == 0x304 {
								f.reader.clientOffered13 = true
							}
						}
					}
				}
				f.emitHello(f.handshake[:4+length])
				f.handshake = f.handshake[4+length:]
				if len(f.handshake) == 0 {
					f.clearHandshake()
					f.handshakeTS = 0
				}
			}
		case 24:
		default:
			status = "unknown_type"
			f.encrypted = true
			f.clearHandshake()
		}
		f.finish(status)
	}
}

func (f *tlsRecordFramer) finish(status string) {
	f.record.Status = status
	if f.record.ContentType == 21 && f.record.AlertState == "" {
		f.record.AlertState = "encrypted_or_unknown"
	}
	f.stampOwner()
	f.emit(f.record)
	f.index++
	f.record = nil
	f.headerBytes, f.prefixBytes = 0, 0
	f.header = [5]byte{}
	f.prefix = [6]byte{}
}

func (f *tlsRecordFramer) gap(skipped int, timestamp int64) {
	if f.stopped {
		return
	}
	if f.record != nil {
		f.noteCurrent()
	}
	initial := skipped == -1 && f.offset == 0 && f.record == nil && f.index == 0
	if f.record == nil {
		f.begin(timestamp)
	}
	f.record.Incomplete, f.record.Loss = true, true
	f.record.SkippedBytes = int64(skipped)
	f.finish("gap")
	if initial {
		f.initialLossUnknown = true
		return
	}
	if skipped > 0 {
		f.offset += uint64(skipped)
	}
	// No speculative resynchronization inside ciphertext after loss.
	f.stopped = true
	f.clearHandshake()
}

func (f *tlsRecordFramer) discard(timestamp int64) {
	if f.stopped {
		return
	}
	if f.record != nil {
		f.noteCurrent()
	}
	if f.record == nil {
		f.begin(timestamp)
	}
	f.record.Incomplete = true
	f.finish("discarded")
	f.stopped = true
	f.clearHandshake()
}

func (f *tlsRecordFramer) eof() {
	if f.record != nil {
		f.record.Incomplete = true
		f.finish("eof")
	}
}
