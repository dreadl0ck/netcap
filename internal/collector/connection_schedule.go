package collector

import (
	"fmt"
	"time"

	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/types"
)

type connectionSchedule struct {
	decoder   *packet.Decoder
	ordinal   uint64
	watermark time.Time
	next      time.Time
}

func (c *Collector) validateConnectionSchedule() error {
	if n := c.config.DecoderConfig.ConnectionPrefixPackets; n < 0 || n > packet.MaxConnectionPrefix {
		return fmt.Errorf("connection prefix must be between 0 and %d packets", packet.MaxConnectionPrefix)
	}
	d, n := c.config.ConnectionSnapshotInterval, c.config.ConnectionSnapshotPackets
	if d == 0 && n == 0 {
		return nil
	}
	if d < 0 || (d > 0 && n > 0) || c.captureKind != "file" {
		return fmt.Errorf("connection snapshots require file capture and one positive interval or packet count")
	}
	return nil
}

func (c *Collector) bindConnectionSchedule() error {
	if c.config.ConnectionSnapshotInterval == 0 && c.config.ConnectionSnapshotPackets == 0 {
		return nil
	}
	for _, dec := range c.packetDecoders {
		if d, ok := dec.(*packet.Decoder); ok && d.Type == types.Type_NC_Connection {
			c.snapshots.decoder = d
			return nil
		}
	}
	return fmt.Errorf("connection snapshots require the Connection decoder")
}

// dispatchMu keeps future packets out until every worker has drained this prefix.
func (c *Collector) snapshotConnections(reason string, at time.Time) bool {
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
	c.setConnectionCheckpoint(reason, at, false)
	d := c.snapshots.decoder
	d.FlushCurrentState()
	if d.FlushError() != nil {
		c.runCancel()
		return false
	}
	return true
}

func (c *Collector) setConnectionCheckpoint(reason string, at time.Time, final bool) {
	s := &c.snapshots
	mark := &types.ConnectionCheckpoint{InputPacketOrdinal: s.ordinal, Reason: reason, Final: final}
	if !s.watermark.IsZero() {
		mark.HasWatermark = true
		mark.WatermarkNS = s.watermark.UnixNano()
		mark.SnapshotAtNS = at.UnixNano()
	}
	s.decoder.Checkpoint = mark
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
			if !c.snapshotConnections("interval", s.next) {
				return false
			}
			// Skip empty ticks without walking long capture gaps.
			s.next = at.Add(interval - at.Sub(s.next)%interval)
		}
	}
	s.watermark = at
	return true
}
