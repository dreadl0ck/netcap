package packet

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/internal/packetview"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const deviceSnapshotPrefix = "device-snapshot/"

type deviceSnapshotState struct {
	mu      sync.Mutex
	rows    map[string]*types.DeviceProfile
	store   *aggregate.Store
	private bool
	key     []byte
}

func (d *Decoder) EnableDeviceSnapshots(store *aggregate.Store, key []byte) {
	d.deviceSnapshots = &deviceSnapshotState{store: store, private: len(key) != 0, key: key}
	if store == nil {
		d.deviceSnapshots.rows = make(map[string]*types.DeviceProfile)
	}
}

type deviceEndpoint struct {
	kind, address string
	received      bool
}

func snapshotIP(e gopacket.Endpoint) string {
	a, ok := netip.AddrFromSlice(e.Raw())
	if !ok || !a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() && !a.IsLoopback() {
		return ""
	}
	return a.Unmap().String()
}

func snapshotMAC(e gopacket.Endpoint) string {
	b := e.Raw()
	if len(b) != 6 || b[0]&1 != 0 || slices.Equal(b, []byte{0, 0, 0, 0, 0, 0}) {
		return ""
	}
	return e.String()
}

func (s *deviceSnapshotState) observe(p gopacket.Packet) error {
	var endpoints [4]deviceEndpoint
	if l := p.NetworkLayer(); l != nil {
		switch l.(type) {
		case *layers.IPv4, *layers.IPv6:
			f := l.NetworkFlow()
			endpoints[0] = deviceEndpoint{"ip-endpoint", snapshotIP(f.Src()), false}
			endpoints[1] = deviceEndpoint{"ip-endpoint", snapshotIP(f.Dst()), true}
		}
	}
	if l, ok := p.LinkLayer().(*layers.Ethernet); ok {
		f := l.LinkFlow()
		endpoints[2] = deviceEndpoint{"link-endpoint", snapshotMAC(f.Src()), false}
		endpoints[3] = deviceEndpoint{"link-endpoint", snapshotMAC(f.Dst()), true}
	}
	scope := packetview.Scope(p)
	count, bytes, first, last := packetview.Accounting(p)
	if count <= 0 || bytes < 0 {
		return fmt.Errorf("invalid DeviceProfile packet accounting")
	}
	ci := p.Metadata().CaptureInfo
	known := !ci.Timestamp.IsZero() && !packetview.TimeUnavailable(ci)
	update := func(tx *aggregate.Tx) error {
		for _, endpoint := range endpoints {
			if endpoint.address == "" {
				continue
			}
			identity := scope + "\x00" + endpoint.kind + "\x00" + endpoint.address
			id := ""
			if s.private {
				id = pseudonym(s.key, "device", identity)
			} else {
				sum := sha256.Sum256([]byte(identity))
				id = hex.EncodeToString(sum[:])
			}
			key := deviceSnapshotPrefix + id
			var row *types.DeviceProfile
			if tx == nil {
				row = s.rows[key]
			} else {
				wire, found, err := tx.Get(key)
				if err != nil {
					return err
				}
				if found {
					row = new(types.DeviceProfile)
					if err := proto.Unmarshal(wire, row); err != nil {
						return err
					}
				}
			}
			if row == nil {
				row = s.newRow(id, scope, endpoint)
			}
			if err := updateDeviceSnapshot(row, endpoint.received, count, uint64(bytes), first, last, known); err != nil {
				return err
			}
			if err := s.save(tx, key, row); err != nil {
				return err
			}
		}
		return nil
	}
	if s.store != nil {
		return s.store.Do(update)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return update(nil)
}

func (s *deviceSnapshotState) newRow(id, scope string, endpoint deviceEndpoint) *types.DeviceProfile {
	address := endpoint.address
	if s.private {
		scope = pseudonym(s.key, "scope", scope)
		domain := "ip"
		if endpoint.kind == "link-endpoint" {
			domain = "mac"
		}
		address = pseudonym(s.key, domain, address)
	}
	r := &types.DeviceProfile{DeviceID: id, IdentityKind: endpoint.kind, NetworkScope: scope}
	if endpoint.kind == "link-endpoint" {
		r.MacAddr = address
	} else {
		r.DeviceIPs = []string{address}
	}
	return r
}

func updateDeviceSnapshot(r *types.DeviceProfile, received bool, count int64, bytes uint64, first, last int64, known bool) error {
	if r.NumPackets > math.MaxInt64-count || r.Bytes > math.MaxUint64-bytes {
		return fmt.Errorf("DeviceProfile counter overflow")
	}
	r.NumPackets += count
	r.Bytes += bytes
	if received {
		r.PacketsReceived += uint64(count)
		r.BytesReceived += bytes
	} else {
		r.PacketsSent += uint64(count)
		r.BytesSent += bytes
	}
	if known {
		if r.HasTimestamps {
			r.Timestamp, r.TimestampLast = min(r.Timestamp, first), max(r.TimestampLast, last)
		} else {
			r.Timestamp, r.TimestampLast, r.HasTimestamps = first, last, true
		}
	}
	r.Checkpoint = nil
	return nil
}

func (s *deviceSnapshotState) save(tx *aggregate.Tx, key string, row *types.DeviceProfile) error {
	if tx == nil {
		s.rows[key] = row
		return nil
	}
	wire, err := proto.Marshal(row)
	if err != nil {
		return err
	}
	return tx.Put(key, wire)
}

func (d *Decoder) writeDeviceSnapshots(final bool) (int64, error) {
	if d.Checkpoint == nil {
		return 0, fmt.Errorf("DeviceProfile snapshot missing checkpoint")
	}
	s := d.deviceSnapshots
	var written int64
	emit := func(key string, row *types.DeviceProfile) error {
		if row.Checkpoint != nil && !final {
			return nil
		}
		if row.SnapshotSequence == math.MaxUint64 {
			return fmt.Errorf("DeviceProfile snapshot sequence exhausted")
		}
		next := *row
		next.SnapshotSequence++
		next.Checkpoint = d.Checkpoint
		if err := d.Writer.Write(&next); err != nil {
			return fmt.Errorf("write DeviceProfile snapshot: %w", err)
		}
		written++
		atomic.AddInt64(&d.NumRecordsWritten, 1)
		if final {
			return nil
		}
		if s.store != nil {
			return s.store.Do(func(tx *aggregate.Tx) error { return s.save(tx, key, &next) })
		}
		return s.save(nil, key, &next)
	}
	if s.store != nil {
		// Write outside the store lock: record observers may read other state.
		after := ""
		for {
			var batch []aggregate.Row
			err := s.store.Do(func(tx *aggregate.Tx) (err error) {
				batch, err = tx.NextBatch(deviceSnapshotPrefix, after)
				return err
			})
			if err != nil || len(batch) == 0 {
				return written, err
			}
			for _, item := range batch {
				row := new(types.DeviceProfile)
				if err := proto.Unmarshal(item.Value, row); err != nil {
					return written, err
				}
				if err := emit(item.Key, row); err != nil {
					return written, err
				}
				after = item.Key
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make([]string, 0, len(s.rows))
	for key := range s.rows {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if err := emit(key, s.rows[key]); err != nil {
			return written, err
		}
	}
	return written, nil
}
