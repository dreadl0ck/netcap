package peerhistory

// seqDeque is an insertion-ordered queue of start sequence IDs.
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

func (d *seqDeque) removeSeq(seq uint64) {
	if d == nil {
		return
	}
	for i := d.head; i < len(d.seqs); i++ {
		if d.seqs[i] != seq {
			continue
		}
		copy(d.seqs[i:], d.seqs[i+1:])
		d.seqs = d.seqs[:len(d.seqs)-1]
		return
	}
}

func key2(a, b string) string {
	return a + "\x00" + b
}

func key3(a, b, c string) string {
	return a + "\x00" + b + "\x00" + c
}

func key5(a, b, c, d, e string) string {
	return a + "\x00" + b + "\x00" + c + "\x00" + d + "\x00" + e
}
