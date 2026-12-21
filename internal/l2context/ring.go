package l2context

import "sort"

type scopeRec struct {
	seq         uint64
	at          int64
	ordinal     uint64
	broadcast   bool
	arpReply    bool
	unsolicited bool
}

// scopeLog keeps per-scope events with prefix counts so window totals are O(log n)
// when timestamps and ordinals arrive in non-decreasing order.
type scopeLog struct {
	ev        []scopeRec
	head      int
	sortedAt  bool
	sortedOrd bool
	lastAt    int64
	lastOrd   uint64
	seen      bool
	prefB     []uint32
	prefR     []uint32
	prefU     []uint32
}

func (s *scopeLog) push(rec scopeRec) {
	if s.seen && rec.at < s.lastAt {
		s.sortedAt = false
	} else if !s.seen {
		s.sortedAt = true
	}
	if s.seen && rec.ordinal < s.lastOrd {
		s.sortedOrd = false
	} else if !s.seen {
		s.sortedOrd = true
	}
	s.seen = true
	s.lastAt = rec.at
	s.lastOrd = rec.ordinal
	s.ev = append(s.ev, rec)
	var b, r, u uint32
	if n := len(s.prefB); n > 0 {
		b, r, u = s.prefB[n-1], s.prefR[n-1], s.prefU[n-1]
	}
	if rec.broadcast {
		b++
	}
	if rec.arpReply {
		r++
	}
	if rec.unsolicited {
		u++
	}
	s.prefB = append(s.prefB, b)
	s.prefR = append(s.prefR, r)
	s.prefU = append(s.prefU, u)
}

func (s *scopeLog) dropOlderThan(oldest uint64) {
	if s == nil {
		return
	}
	for s.head < len(s.ev) && s.ev[s.head].seq < oldest {
		s.head++
	}
	if s.head > 64 && s.head*2 >= len(s.ev) {
		n := copy(s.ev, s.ev[s.head:])
		s.ev = s.ev[:n]
		s.prefB = s.prefB[:n]
		s.prefR = s.prefR[:n]
		s.prefU = s.prefU[:n]
		var b, r, u uint32
		for i := 0; i < n; i++ {
			if s.ev[i].broadcast {
				b++
			}
			if s.ev[i].arpReply {
				r++
			}
			if s.ev[i].unsolicited {
				u++
			}
			s.prefB[i], s.prefR[i], s.prefU[i] = b, r, u
		}
		s.head = 0
	}
}

func (s *scopeLog) empty() bool {
	return s == nil || s.head >= len(s.ev)
}

func (s *scopeLog) live() []scopeRec {
	if s.empty() {
		return nil
	}
	return s.ev[s.head:]
}

func (s *scopeLog) rangeCount(lo, hi int) (broadcasts, replies, unsol uint32) {
	if hi <= lo {
		return 0, 0, 0
	}
	end := s.head + hi - 1
	start := s.head + lo
	broadcasts = s.prefB[end]
	replies = s.prefR[end]
	unsol = s.prefU[end]
	if start > 0 {
		broadcasts -= s.prefB[start-1]
		replies -= s.prefR[start-1]
		unsol -= s.prefU[start-1]
	}
	return broadcasts, replies, unsol
}

type scopeWindow struct {
	broadcasts, replies, unsol uint32
	firstAt, lastAt            int64
}

func (s *scopeLog) query(at int64, ordinal uint64) scopeWindow {
	var out scopeWindow
	live := s.live()
	if len(live) == 0 {
		return out
	}
	apply := func(rec scopeRec) {
		if rec.at > at || !inWindow(at, rec.at) {
			return
		}
		if ordinal > 0 && rec.ordinal > ordinal {
			return
		}
		if out.firstAt == 0 || rec.at < out.firstAt {
			out.firstAt = rec.at
		}
		if rec.at > out.lastAt {
			out.lastAt = rec.at
		}
		if rec.broadcast {
			out.broadcasts++
		}
		if rec.arpReply {
			out.replies++
		}
		if rec.unsolicited {
			out.unsol++
		}
	}
	if !s.sortedAt {
		for _, rec := range live {
			apply(rec)
		}
		return out
	}
	windowStart := at - WindowNS
	lo := sort.Search(len(live), func(i int) bool { return live[i].at > windowStart })
	hi := sort.Search(len(live), func(i int) bool { return live[i].at > at })
	if lo >= hi {
		return out
	}
	if ordinal > 0 && !s.sortedOrd {
		for _, rec := range live[lo:hi] {
			apply(rec)
		}
		return out
	}
	if ordinal > 0 {
		hi = lo + sort.Search(hi-lo, func(i int) bool { return live[lo+i].ordinal > ordinal })
		if lo >= hi {
			return out
		}
	}
	if live[lo].at <= 0 {
		for _, rec := range live[lo:hi] {
			apply(rec)
		}
		return out
	}
	out.broadcasts, out.replies, out.unsol = s.rangeCount(lo, hi)
	out.firstAt = live[lo].at
	out.lastAt = live[hi-1].at
	return out
}

type arpRec struct {
	seq        uint64
	at         int64
	ordinal    uint64
	gratuitous bool
}

type arpLog struct {
	ev        []arpRec
	head      int
	sortedAt  bool
	sortedOrd bool
	lastAt    int64
	lastOrd   uint64
	seen      bool
	prefA     []uint32
	prefG     []uint32
}

func (s *arpLog) push(rec arpRec) {
	if s.seen && rec.at < s.lastAt {
		s.sortedAt = false
	} else if !s.seen {
		s.sortedAt = true
	}
	if s.seen && rec.ordinal < s.lastOrd {
		s.sortedOrd = false
	} else if !s.seen {
		s.sortedOrd = true
	}
	s.seen = true
	s.lastAt = rec.at
	s.lastOrd = rec.ordinal
	s.ev = append(s.ev, rec)
	var a, g uint32
	if n := len(s.prefA); n > 0 {
		a, g = s.prefA[n-1], s.prefG[n-1]
	}
	a++
	if rec.gratuitous {
		g++
	}
	s.prefA = append(s.prefA, a)
	s.prefG = append(s.prefG, g)
}

func (s *arpLog) dropOlderThan(oldest uint64) {
	if s == nil {
		return
	}
	for s.head < len(s.ev) && s.ev[s.head].seq < oldest {
		s.head++
	}
	if s.head > 64 && s.head*2 >= len(s.ev) {
		n := copy(s.ev, s.ev[s.head:])
		s.ev = s.ev[:n]
		s.prefA = s.prefA[:n]
		s.prefG = s.prefG[:n]
		var a, g uint32
		for i := 0; i < n; i++ {
			a++
			if s.ev[i].gratuitous {
				g++
			}
			s.prefA[i], s.prefG[i] = a, g
		}
		s.head = 0
	}
}

func (s *arpLog) empty() bool {
	return s == nil || s.head >= len(s.ev)
}

func (s *arpLog) live() []arpRec {
	if s.empty() {
		return nil
	}
	return s.ev[s.head:]
}

func (s *arpLog) rangeCount(lo, hi int) (arp, grat uint32) {
	if hi <= lo {
		return 0, 0
	}
	end := s.head + hi - 1
	start := s.head + lo
	arp, grat = s.prefA[end], s.prefG[end]
	if start > 0 {
		arp -= s.prefA[start-1]
		grat -= s.prefG[start-1]
	}
	return arp, grat
}

func (s *arpLog) query(at int64, ordinal uint64) (arp, grat uint32) {
	if s == nil {
		return 0, 0
	}
	live := s.live()
	if len(live) == 0 {
		return 0, 0
	}
	count := func(recs []arpRec) (uint32, uint32) {
		var a, g uint32
		for _, rec := range recs {
			if rec.at > at || !inWindow(at, rec.at) {
				continue
			}
			if ordinal > 0 && rec.ordinal > ordinal {
				continue
			}
			a++
			if rec.gratuitous {
				g++
			}
		}
		return a, g
	}
	if !s.sortedAt {
		return count(live)
	}
	windowStart := at - WindowNS
	lo := sort.Search(len(live), func(i int) bool { return live[i].at > windowStart })
	hi := sort.Search(len(live), func(i int) bool { return live[i].at > at })
	if lo >= hi {
		return 0, 0
	}
	if ordinal > 0 && !s.sortedOrd {
		return count(live[lo:hi])
	}
	if ordinal > 0 {
		hi = lo + sort.Search(hi-lo, func(i int) bool { return live[lo+i].ordinal > ordinal })
		if lo >= hi {
			return 0, 0
		}
	}
	return s.rangeCount(lo, hi)
}

func arpLogOf(m map[string]*arpLog, key string) *arpLog {
	d := m[key]
	if d == nil {
		d = &arpLog{}
		m[key] = d
	}
	return d
}

// seqDeque is an insertion-ordered queue of event sequence IDs.
// Front eviction is amortized O(1) via a head index and periodic compaction.
type seqDeque struct {
	seqs   []uint64
	head   int
	sorted bool
	lastAt int64
	seen   bool
}

func (d *seqDeque) push(seq uint64, at int64) {
	if d.seen && at < d.lastAt {
		d.sorted = false
	} else if !d.seen {
		d.sorted = true
	}
	d.seen = true
	d.lastAt = at
	d.seqs = append(d.seqs, seq)
}

func (d *seqDeque) dropOlderThan(oldest uint64) {
	for d.head < len(d.seqs) && d.seqs[d.head] < oldest {
		d.head++
	}
	if d.head > 64 && d.head*2 >= len(d.seqs) {
		n := copy(d.seqs, d.seqs[d.head:])
		d.seqs = d.seqs[:n]
		d.head = 0
	}
}

func (d *seqDeque) live() []uint64 {
	if d == nil || d.head >= len(d.seqs) {
		return nil
	}
	return d.seqs[d.head:]
}

func (d *seqDeque) empty() bool {
	return d == nil || d.head >= len(d.seqs)
}

func key2(a, b string) string {
	return a + "\x00" + b
}
