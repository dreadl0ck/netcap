/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package evidence

import (
	"strconv"
	"time"
)

// ProducerCapability states whether an optional producer capability was
// active for a run, so consumers need not infer it from absent fields.
type ProducerCapability struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Value   string `json:"value,omitempty"`
}

// CaptureCapabilities derives the capability ledger from the capture
// configuration alone; every known capability is listed, enabled or not.
func CaptureCapabilities(c CaptureConfig) []ProducerCapability {
	schedule := c.ConnectionSnapshotNS > 0 || c.ConnectionSnapshotPackets > 0
	with := func(name string, on bool, value string) ProducerCapability {
		if !on {
			value = ""
		}
		return ProducerCapability{Name: name, Enabled: on, Value: value}
	}
	return []ProducerCapability{
		with("connection-snapshot-interval", c.ConnectionSnapshotNS > 0, time.Duration(c.ConnectionSnapshotNS).String()),
		with("connection-snapshot-packets", c.ConnectionSnapshotPackets > 0, strconv.FormatUint(c.ConnectionSnapshotPackets, 10)),
		with("connection-snapshot-initial", schedule, ""),
		with("connection-checkpoint-availability", schedule, ""),
		with("connection-observation-quality", true, ""),
		with("connection-chronology", schedule || c.HTTPExchangeIDs, ""),
		with("connection-prefix", c.ConnectionPrefixPackets > 0, strconv.Itoa(c.ConnectionPrefixPackets)),
		with("connection-statistics", c.ConnectionStatistics, ""),
		with("protocol-evidence", c.ProtocolEvidence, ""),
		with("http-exchange-ids", c.HTTPExchangeIDs, ""),
		with("http-transaction-links", c.HTTPExchangeIDs, ""),
		with("incremental-http", c.IncrementalHTTP, ""),
		with("device-profile-snapshots", c.DeviceProfileSnapshots, ""),
		with("observation-profile", c.ObservationProfile != "", c.ObservationProfile),
		with("reassembly", c.Reassembly, ""),
	}
}
