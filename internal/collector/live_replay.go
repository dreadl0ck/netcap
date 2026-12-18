package collector

import (
	"context"
	"errors"
	"io"

	"github.com/gopacket/gopacket"
)

// livePacketReader is the packet source CollectLive reads. Tests replace
// openLivePackets to replay a capture through the live schedule path.
type livePacketReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	Close() error
}

// openLivePackets, when set, supplies CollectLive instead of the host interface.
var openLivePackets func(iface string) (livePacketReader, error)

type captureReplay struct {
	reader captureReader
	file   interface{ Close() error }
}

func (r captureReplay) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return r.reader.ReadPacketData()
}

func (r captureReplay) Close() error { return r.file.Close() }

// openCaptureReplay reads path with the offline capture reader so a live replay
// keeps the same timestamps and source ordinals.
func openCaptureReplay(path string) (livePacketReader, error) {
	reader, file, err := openCaptureInput(path, false)
	if err != nil {
		return nil, err
	}
	return captureReplay{reader: reader, file: file}, nil
}

// replayLive runs the hooked reader. The caller owns cleanup.
func (c *Collector) replayLive(ctx context.Context) (bool, error) {
	if openLivePackets == nil {
		return false, nil
	}
	reader, err := openLivePackets(c.captureSource)
	if err != nil {
		return true, err
	}
	defer reader.Close()
	if err = c.initialize(true); err != nil {
		return true, err
	}
	c.mu.Lock()
	c.isLive = true
	c.mu.Unlock()
	stopProgress := c.printProgressInterval()
	stopPeriodicFlush := c.startPeriodicFlush()
	defer close(stopProgress)
	defer close(stopPeriodicFlush)
	return true, c.serveLivePackets(ctx, reader)
}

func (c *Collector) serveLivePackets(ctx context.Context, reader livePacketReader) error {
	stopIdle := c.startConnectionScheduleIdleFlush()
	defer close(stopIdle)
	for {
		select {
		case <-c.runCtx.Done():
			return nil
		case <-ctx.Done():
			return nil
		default:
		}
		data, ci, err := reader.ReadPacketData()
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.captureComplete = true
				return nil
			}
			if err.Error() == "Timeout Expired" {
				c.flushIdleConnectionSchedule(c.connectionScheduleIdle())
				continue
			}
			return err
		}
		if !c.handleRawPacketData(data, &ci) {
			return nil
		}
	}
}
