package defaults

// TCP limits remain opt-in until finite-budget degradation preserves capture output.
const (
	MaxRetainedTCPBytes        int64 = 0
	MaxRetainedReassemblyBytes int64 = 0
	MaxRetainedTCPStateBytes   int64 = 0
	// Holds the nodpi peak of sec-macof (58 MB) and ooo30k (82 MB) in memory.
	MaxAggregateStateBytes int64 = 96 << 20
)
