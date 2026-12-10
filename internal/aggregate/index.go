package aggregate

const indexLevels = 24

type indexNode struct {
	key  string
	next []*indexNode
}

// keyIndex orders the cached keys: a skip list with a fixed-seed generator,
// so a run's layout and cost do not vary.
type keyIndex struct {
	head  indexNode
	level int
	seed  uint64
}

func newKeyIndex() *keyIndex {
	return &keyIndex{head: indexNode{next: make([]*indexNode, indexLevels)}, level: 1, seed: 0x9e3779b97f4a7c15}
}

func (x *keyIndex) randomLevel() int {
	x.seed ^= x.seed << 13
	x.seed ^= x.seed >> 7
	x.seed ^= x.seed << 17
	level := 1
	for r := x.seed; level < indexLevels && r&3 == 0; r >>= 2 {
		level++
	}
	return level
}

// below returns the last node whose key is less than key, or the head.
func (x *keyIndex) below(key string, update *[indexLevels]*indexNode) *indexNode {
	n := &x.head
	for i := x.level - 1; i >= 0; i-- {
		for n.next[i] != nil && n.next[i].key < key {
			n = n.next[i]
		}
		if update != nil {
			update[i] = n
		}
	}
	return n
}

func (x *keyIndex) insert(key string) {
	var update [indexLevels]*indexNode
	if n := x.below(key, &update).next[0]; n != nil && n.key == key {
		return
	}
	level := x.randomLevel()
	for ; x.level < level; x.level++ {
		update[x.level] = &x.head
	}
	node := &indexNode{key: key, next: make([]*indexNode, level)}
	for i := range level {
		node.next[i], update[i].next[i] = update[i].next[i], node
	}
}

func (x *keyIndex) remove(key string) {
	var update [indexLevels]*indexNode
	node := x.below(key, &update).next[0]
	if node == nil || node.key != key {
		return
	}
	for i := range node.next {
		if update[i].next[i] == node {
			update[i].next[i] = node.next[i]
		}
	}
	for x.level > 1 && x.head.next[x.level-1] == nil {
		x.level--
	}
}

// atLeast returns the first node with a key >= key.
func (x *keyIndex) atLeast(key string) *indexNode { return x.below(key, nil).next[0] }

// after returns the first node with a key > key.
func (x *keyIndex) after(key string) *indexNode {
	n := x.atLeast(key)
	if n != nil && n.key == key {
		return n.next[0]
	}
	return n
}

// lessThan returns the last node with a key < key.
func (x *keyIndex) lessThan(key string) *indexNode {
	if n := x.below(key, nil); n != &x.head {
		return n
	}
	return nil
}

// atMost returns the last node with a key <= key.
func (x *keyIndex) atMost(key string) *indexNode {
	n := x.below(key, nil)
	if next := n.next[0]; next != nil && next.key == key {
		return next
	}
	if n == &x.head {
		return nil
	}
	return n
}
