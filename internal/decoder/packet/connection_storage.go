package packet

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
)

// storedDirty tracks aggregate-store connection keys updated since the previous
// changed-only flush. Store operations are serialized, so the map needs no lock.
var storedDirty map[string]struct{}

// storedDecoded keeps the live decoded connection for keys currently held by
// the aggregate store so snapshot flushes do not unmarshal every dirty row.
var storedDecoded map[string]*connection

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

type connectionSortItem struct {
	ident string
	order string
}

func connectionKeysLocked() []string {
	idents := make([]string, 0, len(conns.Items))
	for ident := range conns.Items {
		idents = append(idents, ident)
	}
	return idents
}

func markConnectionDirtyLocked(key string, c *connection) {
	if c != nil {
		c.ident = key
	}
	if conns.dirty == nil {
		conns.dirty = make(map[string]struct{})
	}
	conns.dirty[key] = struct{}{}
}

func markConnectionDirty(c *connection) {
	if c == nil || c.ident == "" || (conf != nil && conf.AggregateStore != nil) {
		return
	}
	conns.Lock()
	markConnectionDirtyLocked(c.ident, c)
	conns.Unlock()
}

func takeDirtyConnectionKeysLocked() []string {
	idents := make([]string, 0, len(conns.dirty))
	for ident := range conns.dirty {
		idents = append(idents, ident)
	}
	conns.dirty = make(map[string]struct{})
	return idents
}

func restoreDirtyConnections(items []*connection) {
	conns.Lock()
	for _, conn := range items {
		if conn != nil && conn.ident != "" {
			markConnectionDirtyLocked(conn.ident, conn)
		}
	}
	conns.Unlock()
}

func markStoredDirty(key string) {
	if storedDirty == nil {
		storedDirty = make(map[string]struct{})
	}
	storedDirty[key] = struct{}{}
}

func takeStoredDirtyKeys() []string {
	keys := make([]string, 0, len(storedDirty))
	for key := range storedDirty {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	storedDirty = make(map[string]struct{})
	return keys
}

func snapshotOrderKey(checkpoint bool, ident string, c *connection) string {
	if !checkpoint {
		return ident
	}
	if c.snapshotOrder != "" {
		return c.snapshotOrder
	}
	var order string
	if c.archived {
		base := ident[:strings.LastIndexByte(ident, '/')]
		order = connectionHistoryKey(connectionHistoryPrefix(base), c.startedAt, c.generation)
	} else {
		order = connectionCurrentKey(ident)
	}
	c.snapshotOrder = order
	return order
}

// Match EachStable order for scheduled memory snapshots, including archived tuples.
func sortConnectionKeys(d *Decoder, keys []string) {
	checkpoint := d != nil && d.Checkpoint != nil
	if !checkpoint {
		sort.Strings(keys)
		return
	}
	items := make([]connectionSortItem, len(keys))
	for i, key := range keys {
		items[i] = connectionSortItem{ident: key, order: snapshotOrderKey(true, key, conns.Items[key])}
	}
	slices.SortFunc(items, func(a, b connectionSortItem) int {
		return strings.Compare(a.order, b.order)
	})
	for i := range items {
		keys[i] = items[i].ident
	}
}

func putStoredConnection(tx *aggregate.Tx, key string, c *connection) error {
	wire, err := marshalConnection(c)
	if err != nil {
		return err
	}
	if err = tx.Put(key, wire); err != nil {
		return err
	}
	if storedDecoded == nil {
		storedDecoded = make(map[string]*connection)
	}
	storedDecoded[key] = c
	return nil
}

func loadStoredConnection(key string, wire []byte) (*connection, error) {
	if storedDecoded != nil {
		if c := storedDecoded[key]; c != nil {
			return c, nil
		}
	}
	c, err := unmarshalConnection(wire)
	if err != nil {
		return nil, err
	}
	if storedDecoded == nil {
		storedDecoded = make(map[string]*connection)
	}
	storedDecoded[key] = c
	return c, nil
}

func resetStoredDecoded() {
	storedDecoded = nil
}

func putDirtyStoredConnection(tx *aggregate.Tx, key string, c *connection) error {
	if err := putStoredConnection(tx, key, c); err != nil {
		return err
	}
	markStoredDirty(key)
	return nil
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
			return putDirtyStoredConnection(tx, key, makeConnection(p, id, ll, nl, tl, 0))
		}
		c, err := loadStoredConnection(key, wire)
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
				c, err = loadStoredConnection(key, wire)
				if err != nil {
					return err
				}
				touchConnection(c)
			}
		}
		if !c.archived && connectionNewSYN(c, p) {
			c.archived, c.endedAt = true, at
			noteTerminal(c, p)
			if err := putDirtyStoredConnection(tx, connectionHistoryKey(prefix, c.startedAt, c.generation), c); err != nil {
				return err
			}
			return putDirtyStoredConnection(tx, key, makeConnection(p, id, ll, nl, tl, c.generation+1))
		}
		updateConnection(c, p, ll, nl, tl)
		credit = c.takeHelloCredit()
		return putDirtyStoredConnection(tx, key, c)
	})
}

func seedStoredConnectionTor(tx *aggregate.Tx) error {
	if !conf.TorCertificates.NeedsCorrelation() {
		return nil
	}
	return tx.EachStable("connection/", func(_ string, wire []byte) error {
		c, err := unmarshalConnection(wire)
		if err == nil {
			seedConnectionTor(c)
		}
		return err
	})
}

func writeStoredConnection(d *Decoder, tx *aggregate.Tx, key string, wire []byte, changedOnly bool) (bool, error) {
	// Check the fixed state flags before decoding unchanged protobufs.
	if changedOnly && storedConnectionFlushed(wire) {
		return false, nil
	}
	c, err := loadStoredConnection(key, wire)
	if err != nil {
		return false, err
	}
	if err := writeConnectionRecord(d, c, !changedOnly); err != nil {
		return false, err
	}
	if !changedOnly && d.Checkpoint != nil && d.Checkpoint.Final {
		return true, nil // No subsequent update can consume the terminal state.
	}
	c.flushed = changedOnly
	return true, putStoredConnection(tx, key, c)
}

func flushDirtyStoredConnections(d *Decoder, tx *aggregate.Tx) (int64, error) {
	keys := takeStoredDirtyKeys()
	var count int64
	for i, key := range keys {
		wire, found, err := tx.Get(key)
		if err != nil {
			restoreStoredDirtyKeys(keys[i:])
			return count, err
		}
		if !found {
			continue
		}
		wrote, err := writeStoredConnection(d, tx, key, wire, true)
		if err != nil {
			restoreStoredDirtyKeys(keys[i:])
			return count, err
		}
		if wrote {
			count++
		}
	}
	return count, nil
}

func restoreStoredDirtyKeys(keys []string) {
	for _, key := range keys {
		markStoredDirty(key)
	}
}

// flushStoredConnections writes every stored connection, or with changedOnly
// those updated since the previous changed-only flush.
func flushStoredConnections(d *Decoder, changedOnly bool) (int64, error) {
	var count int64
	err := conf.AggregateStore.Do(func(tx *aggregate.Tx) error {
		if err := seedStoredConnectionTor(tx); err != nil {
			return err
		}
		if changedOnly {
			var err error
			count, err = flushDirtyStoredConnections(d, tx)
			return err
		}
		storedDirty = nil
		return tx.EachStable("connection/", func(key string, wire []byte) error {
			wrote, err := writeStoredConnection(d, tx, key, wire, false)
			if wrote {
				count++
			}
			return err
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
