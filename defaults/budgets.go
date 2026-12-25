package defaults

// TCP limits remain opt-in until finite-budget degradation preserves capture
// output, except the reader payload budget: MaxRetainedTCPBytes bounds copied
// TCP payload by default (E8, v0.17.2 recheck). Unless the operator sets the
// flag, capture degrades the affected flows (exit 2) instead of aborting; the
// eval corpora peak at 297 MiB (TUC mythic_exfil), well below the default.
const (
	MaxRetainedTCPBytes        int64 = 1 << 30
	MaxRetainedReassemblyBytes int64 = 0
	MaxRetainedTCPStateBytes   int64 = 0
	// Holds large offline captures in memory so rerun-style jobs spill less.
	// Scratch files still default to the OS temporary directory.
	MaxAggregateStateBytes int64 = 1 << 30
)
