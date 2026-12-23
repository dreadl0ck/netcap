package webui

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// snapshotPass is one run of RecordConnectionSnapshots.
type snapshotPass struct {
	input, out, bpf string
	interval        time.Duration
	v09Context      bool
}

// RecordConnectionSnapshots writes a Connection audit of a capture file to out
// that carries what traffic models need, as RuntimeConfig requests it. It
// leaves the analysis of the file alone, applies its BPF filter, and always
// looks up DNS. Calls exclude each other.
func (s *Server) RecordConnectionSnapshots(ctx context.Context, input, out string) error {
	s.mu.RLock()
	rc := s.runtimeSnapshotLocked()
	pass := snapshotPass{input, out, s.fileBPFFilters[input], rc.ConnectionSnapshotInterval, rc.ConnectionV09Context}
	s.mu.RUnlock()
	if pass.interval <= 0 {
		return errors.New("no Connection snapshot interval configured")
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	return s.recordConnectionSnapshots(ctx, pass)
}

// liveConnectionArgs request the inputs of traffic models for a live capture. A
// schedule without the Connection decoder would fail it.
func (snapshot *jobSettings) liveConnectionArgs() []string {
	listed := func(list string) bool {
		return slices.ContainsFunc(strings.Split(list, ","), func(name string) bool { return strings.TrimSpace(name) == "Connection" })
	}
	rc := snapshot.Runtime
	if rc.ConnectionSnapshotInterval <= 0 || snapshot.IncludeDecoders != "" && !listed(snapshot.IncludeDecoders) || listed(snapshot.ExcludeDecoders) {
		return nil
	}
	return []string{
		"-connection-snapshot-interval=" + rc.ConnectionSnapshotInterval.String(), "-connection-snapshot-strict=true",
		"-connection-v09-context=" + strconv.FormatBool(rc.ConnectionV09Context),
	}
}
