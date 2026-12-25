package peerhistory

// idStamp is a generation-counted set of interned uint32 IDs. Lookup reuses
// one stamp per distinct-count instead of rebuilding hash maps on every call.
type idStamp struct {
	gen []uint32
	cur uint32
	n   int
}

func (s *idStamp) grow(size int) {
	if size < 1 {
		size = 1
	}
	if cap(s.gen) < size {
		ncap := cap(s.gen) * 2
		if ncap < size {
			ncap = size
		}
		if ncap < 64 {
			ncap = 64
		}
		grown := make([]uint32, size, ncap)
		copy(grown, s.gen)
		s.gen = grown
		return
	}
	if len(s.gen) < size {
		s.gen = s.gen[:size]
	}
}

func (s *idStamp) reset(size int) {
	s.grow(size)
	s.cur++
	if s.cur == 0 {
		clear(s.gen)
		s.cur = 1
	}
	s.n = 0
}

func (s *idStamp) add(id uint32) bool {
	if int(id) >= len(s.gen) {
		s.grow(int(id) + 1)
	}
	if s.gen[id] == s.cur {
		return false
	}
	s.gen[id] = s.cur
	s.n++
	return true
}

func (s *idStamp) has(id uint32) bool {
	return int(id) < len(s.gen) && s.gen[id] == s.cur
}
