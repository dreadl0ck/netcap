package packet

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
)

type connectionDiskState struct {
	Flags, SYNTTL                                                             uint8
	PacketsClient, PacketsServer                                              int64
	WindowSum, WindowSamples                                                  uint64
	StartedAt, EndedAt                                                        int64
	Generation                                                                uint64
	SYNTimestamp, SYNACKTimestamp, ClientHelloTimestamp, ServerHelloTimestamp int64
	SYNSequence                                                               uint32
	HandshakeACKTimestamp, ResetTimestamp, PrefixLast                         int64
	SYNACKSequence                                                            uint32
	SequenceEnd                                                               [2]uint32
	SequenceSeen                                                              [2]bool
	TerminalOrdinal                                                           uint64
	TerminalPacketNS, LastOrdinalNS                                           int64
}

func marshalConnection(c *connection) ([]byte, error) {
	record := *c.Connection
	record.Applications = nil
	for app := range c.applications {
		record.Applications = append(record.Applications, app)
	}
	sort.Strings(record.Applications)
	wire, err := proto.Marshal(&record)
	if err != nil {
		return nil, err
	}
	var flags uint8
	for i, flag := range []bool{c.archived, c.tcpClosed, c.tcpSynSeen, c.finClient, c.finServer, c.flushed, c.helloDone} {
		if flag {
			flags |= 1 << i
		}
	}
	state := connectionDiskState{flags, c.synTTL, c.packetsClientToServer, c.packetsServerToClient, c.windowSum, c.windowSamples, c.startedAt, c.endedAt, c.generation, c.synTimestamp, c.synAckTimestamp, c.clientHelloTimestamp, c.serverHelloTimestamp, c.tcpSynSequence, c.handshakeACKTimestamp, c.resetTimestamp, c.prefixLastNS, c.synAckSequence, c.seqEnd, c.seqSeen, c.terminalOrdinal, c.terminalPacketNS, c.lastOrdinalNS}
	var buffer bytes.Buffer
	buffer.Grow(len(wire) + 160 + len(c.clientIP) + len(c.clientPort) + len(c.sni))
	if err = binary.Write(&buffer, binary.LittleEndian, uint32(len(wire))); err != nil {
		return nil, err
	}
	buffer.Write(wire)
	if err = binary.Write(&buffer, binary.LittleEndian, state); err != nil {
		return nil, err
	}
	for _, text := range []string{c.clientIP, c.clientPort, c.sni} {
		if err = binary.Write(&buffer, binary.LittleEndian, uint32(len(text))); err != nil {
			return nil, err
		}
		buffer.WriteString(text)
	}
	hello := marshalHelloAssembly(c.hello)
	if err = binary.Write(&buffer, binary.LittleEndian, uint32(len(hello))); err != nil {
		return nil, err
	}
	buffer.Write(hello)
	httpState := marshalHTTPAssembly(c.http)
	if err = binary.Write(&buffer, binary.LittleEndian, uint32(len(httpState))); err != nil {
		return nil, err
	}
	buffer.Write(httpState)
	ics := marshalICS(c.ics)
	if err = binary.Write(&buffer, binary.LittleEndian, uint32(len(ics))); err != nil {
		return nil, err
	}
	buffer.Write(ics)
	return buffer.Bytes(), nil
}

func unmarshalConnection(data []byte) (*connection, error) {
	reader := bytes.NewReader(data)
	var length uint32
	if err := binary.Read(reader, binary.LittleEndian, &length); err != nil {
		return nil, err
	}
	if uint64(length) > uint64(reader.Len()) {
		return nil, io.ErrUnexpectedEOF
	}
	var record types.Connection
	if err := proto.Unmarshal(data[4:4+int(length)], &record); err != nil {
		return nil, err
	}
	if _, err := reader.Seek(int64(length), io.SeekCurrent); err != nil {
		return nil, err
	}
	var state connectionDiskState
	if err := binary.Read(reader, binary.LittleEndian, &state); err != nil {
		return nil, err
	}
	var texts [6][]byte
	for i := range texts {
		if err := binary.Read(reader, binary.LittleEndian, &length); err != nil {
			return nil, err
		}
		if uint64(length) > uint64(reader.Len()) {
			return nil, io.ErrUnexpectedEOF
		}
		texts[i] = make([]byte, int(length))
		if _, err := io.ReadFull(reader, texts[i]); err != nil {
			return nil, err
		}
	}
	if reader.Len() != 0 {
		return nil, fmt.Errorf("trailing connection state bytes")
	}
	c := &connection{Connection: &record, clientIP: string(texts[0]), clientPort: string(texts[1]), sni: string(texts[2]), packetsClientToServer: state.PacketsClient, packetsServerToClient: state.PacketsServer, windowSum: state.WindowSum, windowSamples: state.WindowSamples, startedAt: state.StartedAt, endedAt: state.EndedAt, generation: state.Generation, synTimestamp: state.SYNTimestamp, synAckTimestamp: state.SYNACKTimestamp, clientHelloTimestamp: state.ClientHelloTimestamp, serverHelloTimestamp: state.ServerHelloTimestamp, tcpSynSequence: state.SYNSequence, synTTL: state.SYNTTL, archived: state.Flags&1 != 0, tcpClosed: state.Flags&2 != 0, tcpSynSeen: state.Flags&4 != 0, finClient: state.Flags&8 != 0, finServer: state.Flags&16 != 0, flushed: state.Flags&32 != 0, helloDone: state.Flags&64 != 0, handshakeACKTimestamp: state.HandshakeACKTimestamp, resetTimestamp: state.ResetTimestamp, prefixLastNS: state.PrefixLast, synAckSequence: state.SYNACKSequence, seqEnd: state.SequenceEnd, seqSeen: state.SequenceSeen, terminalOrdinal: state.TerminalOrdinal, terminalPacketNS: state.TerminalPacketNS, lastOrdinalNS: state.LastOrdinalNS}
	var err error
	if c.hello, err = unmarshalHelloAssembly(texts[3]); err != nil {
		return nil, err
	}
	if c.http, err = unmarshalHTTPAssembly(texts[4]); err != nil {
		return nil, err
	}
	if c.ics, err = unmarshalICS(texts[5]); err != nil {
		return nil, err
	}
	if len(record.Applications) > 0 {
		c.applications = make(map[string]struct{}, len(record.Applications))
		for _, app := range record.Applications {
			c.applications[app] = struct{}{}
		}
	}
	record.Applications = nil
	return c, nil
}

func connectionHistoryPrefix(key string) string {
	return "connection/history/" + base64.RawURLEncoding.EncodeToString([]byte(key)) + "/"
}

func connectionHistoryKey(prefix string, started int64, generation uint64) string {
	return fmt.Sprintf("%s%016x/%016x", prefix, uint64(started)^(uint64(1)<<63), generation)
}

func connectionCurrentKey(base string) string {
	return "connection/current/" + base64.RawURLEncoding.EncodeToString([]byte(base))
}

// Match EachStable order for scheduled memory snapshots, including archived tuples.
func sortConnectionKeys(d *Decoder, keys []string) {
	if d.Checkpoint == nil {
		sort.Strings(keys)
		return
	}
	order := make(map[string]string, len(keys))
	for _, key := range keys {
		c := conns.Items[key]
		if c.archived {
			base := key[:strings.LastIndexByte(key, '/')]
			order[key] = connectionHistoryKey(connectionHistoryPrefix(base), c.startedAt, c.generation)
		} else {
			order[key] = connectionCurrentKey(key)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return order[keys[i]] < order[keys[j]] })
}

func putStoredConnection(tx *aggregate.Tx, key string, c *connection) error {
	wire, err := marshalConnection(c)
	if err != nil {
		return err
	}
	return tx.Put(key, wire)
}

func handleStoredConnection(p gopacket.Packet, id connectionID, ll gopacket.LinkLayer, nl gopacket.NetworkLayer, tl gopacket.TransportLayer) {
	var credit *hostHelloCredit
	// The store is not re-entrant: Host is credited after Do returns.
	defer func() { credit.apply() }()
	_ = conf.AggregateStore.Do(func(tx *aggregate.Tx) error {
		base := id.String()
		key := connectionCurrentKey(base)
		wire, found, err := tx.Get(key)
		if err != nil {
			return err
		}
		if !found {
			return putStoredConnection(tx, key, makeConnection(p, id, ll, nl, tl, 0))
		}
		c, err := unmarshalConnection(wire)
		if err != nil {
			return err
		}
		touchConnection(c)
		prefix := connectionHistoryPrefix(base)
		at := p.Metadata().Timestamp.UnixNano()
		if at < c.startedAt {
			var historyKey string
			historyKey, wire, found, err = tx.Find(prefix, connectionHistoryKey(prefix, at, ^uint64(0)), true)
			if err != nil {
				return err
			}
			if !found {
				historyKey, wire, found, err = tx.Find(prefix, "", false)
				if err != nil {
					return err
				}
			}
			if found {
				key = historyKey
				c, err = unmarshalConnection(wire)
				if err != nil {
					return err
				}
				touchConnection(c)
			}
		}
		if !c.archived && connectionNewSYN(c, p) {
			c.archived, c.endedAt = true, at
			noteTerminal(c, p)
			if err := putStoredConnection(tx, connectionHistoryKey(prefix, c.startedAt, c.generation), c); err != nil {
				return err
			}
			return putStoredConnection(tx, key, makeConnection(p, id, ll, nl, tl, c.generation+1))
		}
		updateConnection(c, p, ll, nl, tl)
		credit = c.takeHelloCredit()
		return putStoredConnection(tx, key, c)
	})
}

// flushStoredConnections writes every stored connection, or with changedOnly
// those updated since the previous changed-only flush.
func flushStoredConnections(d *Decoder, changedOnly bool) (int64, error) {
	var count int64
	err := conf.AggregateStore.Do(func(tx *aggregate.Tx) error {
		if conf.TorCertificates.NeedsCorrelation() {
			if err := tx.EachStable("connection/", func(_ string, wire []byte) error {
				c, err := unmarshalConnection(wire)
				if err == nil {
					seedConnectionTor(c)
				}
				return err
			}); err != nil {
				return err
			}
		}
		return tx.EachStable("connection/", func(key string, wire []byte) error {
			// Check the fixed state flags before decoding unchanged protobufs.
			if changedOnly && storedConnectionFlushed(wire) {
				return nil
			}
			c, err := unmarshalConnection(wire)
			if err != nil {
				return err
			}
			if err := writeConnectionRecord(d, c, !changedOnly); err != nil {
				return err
			}
			count++
			if !changedOnly && d.Checkpoint != nil && d.Checkpoint.Final {
				return nil // No subsequent update can consume the terminal state.
			}
			c.flushed = changedOnly
			return putStoredConnection(tx, key, c)
		})
	})
	return count, err
}

func storedConnectionFlushed(wire []byte) bool {
	if len(wire) < 4 {
		return false
	}
	at := 4 + uint64(binary.LittleEndian.Uint32(wire))
	return at < uint64(len(wire)) && wire[at]&32 != 0
}
