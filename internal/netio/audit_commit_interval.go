/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package netio

import (
	"sync/atomic"
	"time"
)

// commitInterval is the minimum wall-clock time between durable publishes of
// intermediate flushes: a file sync plus a commit marker write and replace.
// Zero, the default used by live capture, publishes on every flush.
var commitInterval atomic.Int64

// SetCommitInterval bounds how often a non-final Flush makes its prefix durable
// and visible to resumable readers. Offline file captures set it because
// capture-time connection snapshots flush once per interval of capture time,
// which on a long capture means tens of thousands of syncs and marker renames.
// Close always syncs and publishes the final closed marker, so crash safety at
// close is unchanged; between publishes the marker lags by at most the interval.
func SetCommitInterval(d time.Duration) {
	if d < 0 {
		d = 0
	}
	commitInterval.Store(int64(d))
}

// CommitInterval reports the current interval.
func CommitInterval() time.Duration {
	return time.Duration(commitInterval.Load())
}

// durableDue reports whether an intermediate flush should sync and publish.
// The first flush always publishes so Close can finalize an existing marker.
func durableDue(last, now time.Time) bool {
	d := CommitInterval()
	return d <= 0 || last.IsZero() || now.Sub(last) >= d
}
