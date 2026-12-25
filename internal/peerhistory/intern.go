package peerhistory

type internTable struct {
	ids map[string]uint32
}

func newInternTable() internTable {
	return internTable{ids: map[string]uint32{}}
}

func (t *internTable) id(s string) uint32 {
	if s == "" {
		return 0
	}
	if id, ok := t.ids[s]; ok {
		return id
	}
	id := uint32(len(t.ids) + 1)
	t.ids[s] = id
	return id
}

func (t *internTable) size() int {
	return len(t.ids) + 1
}

type pairKey struct {
	a, b uint32
}

type tripleKey struct {
	a, b, c uint32
}

type quadKey struct {
	a, b, c, d uint32
}

type quintKey struct {
	a, b, c, d, e uint32
}
