package collector

import (
	"fmt"
	"time"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/types"
)

type connectionSchedule struct {
	decoder        *packet.Decoder
	devices        *packet.Decoder
	ordinal        uint64
	available      uint64
	watermark      time.Time
	next           time.Time
	protocolCounts *aggregate.Store
}

func (c *Collector) validateConnectionSchedule() error {
	if c.config.DecoderConfig.ProtocolEvidence && c.captureKind != "file" {
		return fmt.Errorf("protocol evidence requires file capture")
	}
	if c.config.DecoderConfig.ProtocolEvidence && c.config.DecoderConfig.CSV {
		return fmt.Errorf("protocol evidence requires protobuf or JSON output")
	}
	if n := c.config.DecoderConfig.ConnectionPrefixPackets; n < 0 || n > packet.MaxConnectionPrefix {
		return fmt.Errorf("connection prefix must be between 0 and %d packets", packet.MaxConnectionPrefix)
	}
	d, n := c.config.ConnectionSnapshotInterval, c.config.ConnectionSnapshotPackets
	if c.config.DecoderConfig.DeviceProfileSnapshots && (d == 0 && n == 0 || c.config.DecoderConfig.CSV || c.config.DecoderConfig.Null) {
		return fmt.Errorf("device profile snapshots require an offline Connection schedule and protobuf or JSON output")
	}
	if d == 0 && n == 0 {
		return nil
	}
	if d < 0 || (d > 0 && n > 0) || c.captureKind != "file" {
		return fmt.Errorf("connection snapshots require file capture and one positive interval or packet count")
	}
	return nil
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
	mark := &types.ConnectionCheckpoint{InputPacketOrdinal: s.ordinal, AvailableInputPacketOrdinal: available, Reason: reason, Final: final}
	if !s.watermark.IsZero() {
		mark.HasWatermark = true
		mark.WatermarkNS = s.watermark.UnixNano()
		mark.SnapshotAtNS = at.UnixNano()
	}
	s.decoder.Checkpoint = mark
	if s.devices != nil {
		s.devices.Checkpoint = mark
	}
}

func (c *Collector) beforeSnapshotPacket(at time.Time, known bool) bool {
	s := &c.snapshots
	if !known || !at.After(s.watermark) {
		return true
	}
	if interval := c.config.ConnectionSnapshotInterval; interval > 0 {
		if s.next.IsZero() {
			s.next = at.Add(interval)
		} else if !at.Before(s.next) {
			if !c.snapshotConnections("interval", s.next, s.available) {
				return false
			}
			// Skip empty ticks without walking long capture gaps.
			s.next = at.Add(interval - at.Sub(s.next)%interval)
		}
	}
	s.watermark = at
	return true
}
