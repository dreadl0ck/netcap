package collector

import (
	"context"
	"time"
)

// connectionScheduleIdle is the live silence after which an interval schedule
// publishes the packet-time watermark. Zero selects this default; negative disables it.
const defaultConnectionScheduleIdle = 50 * time.Millisecond

func (c *Collector) connectionScheduleIdle() time.Duration {
	if c.config == nil {
		return defaultConnectionScheduleIdle
	}
	switch d := c.config.ConnectionScheduleIdle; {
	case d < 0:
		return -1
	case d == 0:
		return defaultConnectionScheduleIdle
	default:
		return d
	}
}

// startConnectionScheduleIdleFlush publishes one checkpoint when a live interval
// schedule has seen packets and then goes quiet. Packet-time boundaries stay on
// the admission path, so a busy replay does not gain rows.
func (c *Collector) startConnectionScheduleIdleFlush() chan struct{} {
	stop := make(chan struct{})
	idle := c.connectionScheduleIdle()
	if idle < 0 || c.captureKind != "live" || c.config.ConnectionSnapshotInterval <= 0 || c.snapshots.decoder == nil {
		return stop
	}
	tick := idle / 2
	if tick < 5*time.Millisecond {
		tick = 5 * time.Millisecond
	}
	c.startBackground(func(ctx context.Context) {
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				c.flushIdleConnectionSchedule(idle)
			}
		}
	})
	return stop
}

func (c *Collector) flushIdleConnectionSchedule(idle time.Duration) {
	if idle < 0 {
		return
	}
	c.dispatchMu.Lock()
	defer c.dispatchMu.Unlock()
	s := &c.snapshots
	if !c.acceptingPackets || c.workersStopped || s.decoder == nil || s.idleFlushed || s.ordinal == 0 || s.watermark.IsZero() {
		return
	}
	if s.lastAdmitWall.IsZero() || time.Since(s.lastAdmitWall) < idle {
		return
	}
	at := s.watermark
	if !s.lastSnapshotAt.IsZero() && at.Before(s.lastSnapshotAt) {
		at = s.lastSnapshotAt
	}
	if c.snapshotConnections("idle", at, s.ordinal) {
		s.idleFlushed = true
	}
}
