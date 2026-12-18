//go:build !linux

/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package collector

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcap"
	"github.com/pkg/errors"
)

// openLiveHandle is replaced by tests to replay a capture file as a live source.
var openLiveHandle = openPcapLive

// openPcapLive requests a larger kernel capture buffer when bufferBytes > 0.
// Any failure on that path, including activation warnings that pcap_open_live
// accepts, falls back to OpenLive so the device opens exactly as before.
func openPcapLive(iface string, snaplen int, promisc bool, timeout time.Duration, bufferBytes int) (*pcap.Handle, error) {
	if bufferBytes > 0 {
		if inactive, err := pcap.NewInactiveHandle(iface); err == nil {
			handle, err := activatePcapLive(inactive, snaplen, promisc, timeout, bufferBytes)
			inactive.CleanUp()
			if err == nil {
				return handle, nil
			}
		}
	}
	return pcap.OpenLive(iface, int32(snaplen), promisc, timeout)
}

func activatePcapLive(inactive *pcap.InactiveHandle, snaplen int, promisc bool, timeout time.Duration, bufferBytes int) (*pcap.Handle, error) {
	if err := inactive.SetSnapLen(snaplen); err != nil {
		return nil, err
	}
	if err := inactive.SetPromisc(promisc); err != nil {
		return nil, err
	}
	if err := inactive.SetTimeout(timeout); err != nil {
		return nil, err
	}
	if err := inactive.SetBufferSize(bufferBytes); err != nil {
		return nil, err
	}
	return inactive.Activate()
}

// CollectLive starts collection of data from the given interface
// optionally a bpf can be supplied.
// this is the darwin version that uses the pcap lib with c bindings to fetch packets
// currently there is no other option to do that.
func (c *Collector) CollectLive(iface, bpf string, ctx context.Context) (resultErr error) {
	// Recover from any panics during processing
	defer c.recoverFromPanic()
	runCtx, finish, err := c.beginCapture()
	if err != nil {
		return err
	}
	c.captureKind, c.captureSource, c.Bpf = "live", iface, bpf
	defer func() {
		c.captureRunError = resultErr
		finish()
		c.cleanup(false)
		resultErr = c.liveCaptureResult(resultErr)
	}()
	if hooked, hookErr := c.replayLive(ctx); hooked {
		return hookErr
	}

	// open interface in live mode
	// snaplen, promiscuous mode, the timeout and the kernel buffer can be configured over the collector instance
	handle, err := openLiveHandle(iface, c.config.SnapLen, c.config.Promisc, c.liveReadTimeout(), c.config.LiveBufferBytes)
	if err != nil {
		return err
	}
	// close handle on exit
	var handleMu sync.Mutex
	closed := false
	closeHandle := func() {
		handleMu.Lock()
		defer handleMu.Unlock()
		if !closed {
			stats, statsErr := handle.Stats()
			if statsErr != nil {
				c.recordBehaviorCaptureStats(0, 0, false, statsErr)
			} else {
				c.recordBehaviorCaptureStats(uint64(stats.PacketsReceived), uint64(stats.PacketsDropped), false, nil)
			}
			handle.Close()
			closed = true
		}
	}
	defer closeHandle()

	// set BPF if requested
	if bpf != "" {
		err = handle.SetBPFFilter(bpf)
		if err != nil {
			return err
		}
	}

	if err = c.handleLinkType(handle.LinkType()); err != nil {
		return err
	}
	defer interruptCapture(runCtx, ctx, closeHandle)()

	// initialize collector
	if err = c.initialize(true); err != nil {
		return err
	}
	stopIdle := c.startConnectionScheduleIdleFlush()
	defer close(stopIdle)
	defer func() {
		handleMu.Lock()
		defer handleMu.Unlock()
		if closed {
			return
		}
		stats, err := handle.Stats()
		if err != nil {
			c.recordBehaviorCaptureStats(0, 0, false, err)
		} else {
			c.recordBehaviorCaptureStats(uint64(stats.PacketsReceived), uint64(stats.PacketsDropped), false, nil)
		}
	}()

	// Periodic flushes publish cumulative kernel counters in the live checkpoint.
	c.liveKernelStats = func() {
		handleMu.Lock()
		defer handleMu.Unlock()
		if closed {
			return
		}
		if stats, err := handle.Stats(); err == nil {
			c.recordBehaviorCaptureStats(uint64(stats.PacketsReceived), uint64(stats.PacketsDropped), false, nil)
		}
	}
	stopProgress := c.printProgressInterval()
	stopPeriodicFlush := c.startPeriodicFlush()
	stopMaintenance := c.startLiveMaintenance()
	defer close(stopMaintenance)

	c.mu.Lock()
	c.isLive = true
	c.mu.Unlock()

	var (
		data []byte
		ci   gopacket.CaptureInfo
	)

	// read packets from channel
	for {
		select {
		case <-runCtx.Done():
			goto done
		case <-ctx.Done():
			goto done
		default:

			// read next packet
			data, ci, err = handle.ReadPacketData()
			if err != nil {
				if errors.Is(err, io.EOF) {
					goto done
				}

				// Check if shutdown has been initiated (e.g., via signal handler)
				c.statMutex.Lock()
				isShutdown := c.shutdown
				c.statMutex.Unlock()

				// If cleanup is already in progress, exit gracefully
				if isShutdown {
					goto done
				}

				// Pcap timeouts are expected during live capture when no packets arrive
				// within the timeout period. Just continue reading.
				if err.Error() == "Timeout Expired" {
					continue
				}

				// For other errors, perform cleanup and return the error
				resultErr = err
				goto done
			}

			if !c.handleRawPacketData(data, &ci) {
				goto done
			}
		}
	}

done:

	// Stop progress reporting
	close(stopProgress)

	// Stop periodic flushing
	close(stopPeriodicFlush)

	return resultErr
}
