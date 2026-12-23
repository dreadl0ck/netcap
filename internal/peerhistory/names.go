package peerhistory

// names numbers strings, so that lookups compare and count integers. A number
// is reused once no stored start needs it.
type names struct {
	ids  map[string]uint32
	keys []string
	uses []uint32
	free []uint32
}

func (n *names) acquire(s string) uint32 {
	id, ok := n.ids[s]
	if !ok {
		if n.ids == nil {
			n.ids = map[string]uint32{}
		}
		if last := len(n.free) - 1; last >= 0 {
			id, n.free = n.free[last], n.free[:last]
			n.keys[id] = s
		} else {
			id = uint32(len(n.keys))
			n.keys, n.uses = append(n.keys, s), append(n.uses, 0)
		}
		n.ids[s] = id
	}
	n.uses[id]++
	return id
}

func (n *names) release(id uint32) {
	if n.uses[id]--; n.uses[id] == 0 {
		delete(n.ids, n.keys[id])
		n.keys[id] = ""
		n.free = append(n.free, id)
	}
}

// marks is a set of numbers that empties in constant time.
type marks struct {
	round uint32
	at    []uint32
	n     uint32
}

// reset empties the set and makes room for numbers below size.
func (m *marks) reset(size int) {
	if len(m.at) < size {
		m.at = append(m.at, make([]uint32, size-len(m.at))...)
	}
	m.n = 0
	if m.round++; m.round == 0 {
		clear(m.at)
		m.round = 1
	}
}

// add reports whether id is new.
func (m *marks) add(id uint32) bool {
	if m.at[id] == m.round {
		return false
	}
	m.at[id] = m.round
	m.n++
	return true
}

func (m *marks) has(id uint32) bool { return m.at[id] == m.round }
