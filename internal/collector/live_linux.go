//go:build linux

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
	"fmt"
	"io"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/pkg/errors"
)

// CollectLive starts collection of data from the given interface.
// optionally a BPF can be supplied.
// this is the linux version that uses the pure go version from pcapgo to fetch packets live.
func (c *Collector) CollectLive(i string, bpf string, ctx context.Context) (resultErr error) {
	// Recover from any panics during processing
	defer c.recoverFromPanic()
	runCtx, finish, err := c.beginCapture()
	if err != nil {
		return err
	}
	c.captureKind, c.captureSource, c.Bpf = "live", i, bpf
	c.captureLinkType = layers.LinkTypeEthernet
	defer func() {
		c.captureRunError = resultErr
		finish()
		c.cleanup(false)
		resultErr = c.liveCaptureResult(resultErr)
	}()
	if hooked, hookErr := c.replayLive(ctx); hooked {
		return hookErr
	}

	// use raw socket to fetch packet on linux live mode; LiveBufferBytes does not apply to it
	handle, err := pcapgo.NewEthernetHandle(i)
	if err != nil {
		return err
	}
	defer handle.Close()

	// apply BPF filter if specified
	if bpf != "" {
		rawInstructions, err := compileBPFToRaw(bpf)
		if err != nil {
			return err
		}
		if err := handle.SetBPF(rawInstructions); err != nil {
			return fmt.Errorf("failed to set BPF filter: %w", err)
		}
	}
	defer interruptCapture(runCtx, ctx, func() { _ = handle.Close() })()

	// initialize collector
	if err := c.initialize(true); err != nil {
		return err
	}
	stopIdle := c.startConnectionScheduleIdleFlush()
	defer close(stopIdle)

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
	nextStats := time.Time{}
	sampleStats := func() {
		if time.Now().Before(nextStats) {
			return
		}
		nextStats = time.Now().Add(time.Second)
		stats, err := handle.Stats()
		if err != nil {
			c.recordBehaviorCaptureStats(0, 0, true, err)
			return
		}
		c.recordBehaviorCaptureStats(uint64(stats.Packets), uint64(stats.Drops), true, nil)
	}
	defer func() { nextStats = time.Time{}; sampleStats() }()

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
			sampleStats()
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
