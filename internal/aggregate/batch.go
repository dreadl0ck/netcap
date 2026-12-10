package aggregate

const BatchRows = 32
const BatchBytes = 256 << 10

type Row struct {
	Key   string
	Value []byte
}

// NextBatch copies a frozen range before the caller releases Do. Consumers run
// outside Do; mutable ranges must keep Next/Each's per-record visibility.
// One oversized first row is returned to make progress, as with Next.
func (t *Tx) NextBatch(prefix, after string) ([]Row, error) {
	if !t.store.spilled {
		return t.store.cachedBatch(prefix, after, after == ""), nil
	}
	if err := t.flushPrefix(prefix); err != nil {
		return nil, err
	}
	return t.readBatch(prefix, after, after == "")
}

// cachedBatch is readBatch over the cache, before the store has spilled.
func (s *Store) cachedBatch(prefix, after string, first bool) []Row {
	var batch []Row
	bytes := 0
	for n := s.nextCached(prefix, after, first); n != nil && n.key < prefixEnd(prefix) && len(batch) < BatchRows; n = n.next[0] {
		value := s.cache[n.key].Value.(*entry).value
		cost := len(n.key) + len(value) + 64
		if len(batch) > 0 && cost > BatchBytes-bytes {
			break
		}
		batch = append(batch, Row{Key: n.key, Value: append([]byte(nil), value...)})
		bytes += cost
		if bytes >= BatchBytes {
			break
		}
	}
	return batch
}

func (t *Tx) readBatch(prefix, after string, first bool) ([]Row, error) {
	query := `SELECT key,value FROM state WHERE key>? AND key<? ORDER BY key LIMIT ?`
	if first {
		after = prefix
		query = `SELECT key,value FROM state WHERE key>=? AND key<? ORDER BY key LIMIT ?`
	}
	statement, err := t.store.statement(query)
	if err != nil {
		return nil, err
	}
	rows, err := statement.Query(after, prefixEnd(prefix), BatchRows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var batch []Row
	bytes := 0
	for rows.Next() {
		var row Row
		if err := rows.Scan(&row.Key, &row.Value); err != nil {
			return nil, err
		}
		cost := len(row.Key) + len(row.Value) + 64
		if len(batch) > 0 && cost > BatchBytes-bytes {
			break
		}
		batch = append(batch, row)
		bytes += cost
		t.store.health.DiskReads++
		if bytes >= BatchBytes {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return batch, nil
}

// EachStable batches a range whose membership and future rows do not change.
// The callback may rewrite its current row; SQL cursors close before callbacks.
func (t *Tx) EachStable(prefix string, fn func(string, []byte) error) error {
	flushed := false
	last := ""
	first := true
	for {
		var rows []Row
		var err error
		if !t.store.spilled {
			rows = t.store.cachedBatch(prefix, last, first)
		} else {
			// A callback may have made the store spill; the range's dirty rows
			// must reach the file before it is read.
			if !flushed {
				if err = t.flushPrefix(prefix); err != nil {
					return err
				}
				flushed = true
			}
			rows, err = t.readBatch(prefix, last, first)
		}
		if err != nil || len(rows) == 0 {
			return err
		}
		for _, row := range rows {
			if err := fn(row.Key, row.Value); err != nil {
				return err
			}
			last = row.Key
		}
		first = false
	}
}
