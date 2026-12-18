package collector

import (
	"fmt"
	"time"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/types"
)

type connectionSchedule struct {
	decoder           *packet.Decoder
	devices           *packet.Decoder
	ordinal           uint64
	available         uint64
	availablePacketNS int64
	watermark         time.Time
	next              time.Time
	protocolCounts    *aggregate.Store
	// seeded is set from the first admitted packet so a checkpoint never
	// observes a zero watermark.
	seeded         bool
	lastSnapshotAt time.Time
	lastAvailable  uint64
	lastAdmitWall  time.Time
	idleFlushed    bool
}

func (c *Collector) validateConnectionSchedule() error {
	if c.config.DecoderConfig.ProtocolEvidence && c.captureKind != "file" && c.captureKind != "live" {
		return fmt.Errorf("protocol evidence requires file or live capture")
	}
	if c.config.DecoderConfig.ProtocolEvidence && c.config.DecoderConfig.CSV {
		return fmt.Errorf("protocol evidence requires protobuf or JSON output")
	}
	if n := c.config.DecoderConfig.ConnectionPrefixPackets; n < 0 || n > packet.MaxConnectionPrefix {
		return fmt.Errorf("connection prefix must be between 0 and %d packets", packet.MaxConnectionPrefix)
	}
	d, n := c.config.ConnectionSnapshotInterval, c.config.ConnectionSnapshotPackets
	offline := c.captureKind == "file"
	if c.config.DecoderConfig.DeviceProfileSnapshots && (d == 0 && n == 0 || c.config.DecoderConfig.CSV || c.config.DecoderConfig.Null || !offline) {
		return fmt.Errorf("device profile snapshots require an offline Connection schedule and protobuf or JSON output")
	}
	if d == 0 && n == 0 {
		return nil
	}
	return c.validateSnapshotShape(d, n, offline)
}

func (c *Collector) validateSnapshotShape(interval time.Duration, packets uint64, offline bool) error {
	switch {
	case interval < 0 || (interval > 0 && packets > 0):
		return fmt.Errorf("connection snapshots require one positive interval or packet count")
	case packets > 0 && !offline:
		return fmt.Errorf("packet-count connection snapshots require file capture")
	case interval > 0 && !offline && c.captureKind != "live":
		return fmt.Errorf("interval connection snapshots require file or live capture")
	default:
		return nil
	}
}

func (c *Collector) bindConnectionSchedule() error {
	packet.EnableInitialSnapshots(c.config.ConnectionSnapshotInterval > 0 || c.config.ConnectionSnapshotPackets > 0)
	if c.config.ConnectionSnapshotInterval == 0 && c.config.ConnectionSnapshotPackets == 0 && !c.config.DecoderConfig.ProtocolEvidence {
		return nil
	}
	for _, dec := range c.packetDecoders {
		d, ok := dec.(*packet.Decoder)
		if !ok {
			continue
		}
		switch d.Type {
		case types.Type_NC_Connection:
			c.snapshots.decoder = d
			if c.snapshots.protocolCounts != nil {
				d.ReadProtocolCounts = c.readProtocolCounts
			}
		case types.Type_NC_DeviceProfile:
			if c.config.DecoderConfig.DeviceProfileSnapshots {
				c.snapshots.devices = d
			}
		}
	}
	if c.snapshots.decoder == nil {
		return fmt.Errorf("connection snapshots and protocol evidence require the Connection decoder")
	}
	if c.config.DecoderConfig.DeviceProfileSnapshots {
		if c.snapshots.devices == nil {
			return fmt.Errorf("device profile snapshots require the DeviceProfile decoder")
		}
		config := c.config.DecoderConfig
		var key []byte
		if config.ObservationProfile == packet.ProfileNumerical {
			key = config.PseudonymKey
		}
		c.snapshots.devices.EnableDeviceSnapshots(config.AggregateStore, key)
	}
	return nil
}

// dispatchMu keeps future packets out until every worker has drained this prefix.
func (c *Collector) snapshotConnections(reason string, at time.Time, available uint64) bool {
	started := time.Now()
	ok := c.barrierConnections(reason, at, available)
	if c.config.ConnectionBarrierLatency != nil {
		c.config.ConnectionBarrierLatency(time.Since(started))
	}
	return ok
}

func (c *Collector) barrierConnections(reason string, at time.Time, available uint64) bool {
	acks := make([]chan struct{}, len(c.workers))
	for i, w := range c.workers {
		acks[i] = make(chan struct{})
		select {
		case w <- &workerControl{barrier: true, done: acks[i]}:
		case <-c.runCtx.Done():
			return false
		}
	}
	for _, ack := range acks {
		select {
		case <-ack:
		case <-c.runCtx.Done():
			return false
		}
	}
	c.setConnectionCheckpoint(reason, at, false, available)
	for _, d := range []*packet.Decoder{c.snapshots.decoder, c.snapshots.devices} {
		if d == nil {
			continue
		}
		d.FlushCurrentState()
		if d.FlushError() != nil {
			c.runCancel()
			return false
		}
	}
	return true
}

// available is the source record whose admission made the boundary visible.
func (c *Collector) setConnectionCheckpoint(reason string, at time.Time, final bool, available uint64) {
	s := &c.snapshots
	available = s.scheduleAvailable(available)
	if !s.lastSnapshotAt.IsZero() && (at.IsZero() || at.Before(s.lastSnapshotAt)) {
		at = s.lastSnapshotAt
	}
	if s.watermark.IsZero() {
		s.watermark = at
	}
	if s.watermark.IsZero() {
		s.watermark = time.Unix(0, 1)
	}
	if at.IsZero() {
		at = s.watermark
	}
	if at.UnixNano() <= 0 {
		at = time.Unix(0, 1)
	}
	if available < s.lastAvailable {
		available = s.lastAvailable
	}
	s.lastSnapshotAt = at
	s.lastAvailable = available
	mark := &types.ConnectionCheckpoint{
		InputPacketOrdinal:          s.ordinal,
		AvailableInputPacketOrdinal: available,
		Reason:                      reason,
		Final:                       final,
		HasWatermark:                true,
		WatermarkNS:                 s.watermark.UnixNano(),
		SnapshotAtNS:                at.UnixNano(),
	}
	if mark.WatermarkNS <= 0 {
		mark.WatermarkNS = mark.SnapshotAtNS
	}
	s.decoder.Checkpoint = mark
	s.decoder.AvailablePacketNS = s.availablePacketNS
	if s.devices != nil {
		s.devices.Checkpoint = mark
	}
}

func (s *connectionSchedule) scheduleAvailable(available uint64) uint64 {
	if available == 0 {
		available = s.ordinal
	}
	if available == 0 {
		return 1
	}
	return available
}

func (c *Collector) beforeSnapshotPacket(at time.Time, known bool) bool {
	s := &c.snapshots
	if !s.seeded {
		return c.seedSnapshotClock(at, known)
	}
	if interval := c.config.ConnectionSnapshotInterval; interval > 0 && s.next.IsZero() && known && !at.IsZero() {
		s.next = at.Add(interval)
		if at.After(s.watermark) {
			s.watermark = at
		}
		return true
	}
	if !known || !at.After(s.watermark) {
		return true
	}
	if interval := c.config.ConnectionSnapshotInterval; interval > 0 && !s.next.IsZero() && !at.Before(s.next) {
		if !c.snapshotConnections("interval", s.next, s.available) {
			return false
		}
		// Skip empty ticks without walking long capture gaps.
		s.next = at.Add(interval - at.Sub(s.next)%interval)
	}
	s.watermark = at
	return true
}

// seedSnapshotClock anchors the schedule to the first admitted packet.
// A zero capture timestamp still yields a positive watermark so later rows
// cannot start at SnapshotAtNS 0.
func (c *Collector) seedSnapshotClock(at time.Time, known bool) bool {
	s := &c.snapshots
	s.seeded = true
	seeded := at
	if seeded.IsZero() {
		seeded = time.Unix(0, 1)
	}
	s.watermark = seeded
	if known && !at.IsZero() {
		if interval := c.config.ConnectionSnapshotInterval; interval > 0 {
			s.next = at.Add(interval)
		}
	}
	return true
}
