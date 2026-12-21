package dnsquery

// seqDeque is an insertion-ordered queue of event sequence IDs.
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

func hostKey(scope, host, base string) string {
	return scope + "\x00" + host + "\x00" + base
}
