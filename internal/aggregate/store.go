// Package aggregate provides private, bounded resident storage for capture state.
package aggregate

import (
	"container/list"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/maphash"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

type entry struct {
	key   string
	value []byte
	dirty bool
}

type Health struct {
	LimitBytes         int64  `json:"limitBytes"`
	ResidentBytes      int64  `json:"residentBytes"`
	PeakBytes          int64  `json:"peakBytes"`
	DiskReads          uint64 `json:"diskReads"`
	DiskWrites         uint64 `json:"diskWrites"`
	Evictions          uint64 `json:"evictions"`
	DatabaseBytes      int64  `json:"databaseBytes"`
	PreparedStatements uint64 `json:"preparedStatements"`
}

// Store owns an ephemeral SQLite file. ResidentBytes charges encoded values,
// keys and 256 bytes per LRU entry; SQLite has a separate bounded page cache.
// A caller's decoded record and serialization scratch are outside this cache.
//
// Until the byte budget first forces a row to disk the file is empty, so every
// operation is answered from the cache and its ordered key index without SQL.
// From then on the cache is a write-back layer over the file, holding at most
// maxSpilledEntries: state that outgrew the budget is read back from the file
// either way, and a larger resident set only adds GC and index cost. The key
// index stays, so prefix deletes and Find never scan the cache.
type Store struct {
	mu         sync.Mutex
	db         *sql.DB
	conn       *sql.Conn // a Tx would spawn a context watcher per query
	path       string
	cache      map[string]*list.Element
	dirty      map[string]*entry
	dirtyKeys  []string // once spilled: sorted; every key of dirty, plus stale keys that flushRange skips
	dirtyLog   []string // once spilled: keys dirtied since the last merge into dirtyKeys
	lru        list.List
	index      *keyIndex // every cached key, ordered
	spilled    bool      // a row has reached the file
	health     Health
	err        error
	cancel     func()
	closed     bool
	statements map[string]*sql.Stmt
	diskKeys   []uint64
	seed       maphash.Seed
}

// Tx is valid only inside Do's callback. Callbacks must not call Store methods.
type Tx struct{ store *Store }

func Open(directory string, limit int64, cancel func()) (*Store, error) {
	if limit < 0 {
		return nil, fmt.Errorf("aggregate cache limit cannot be negative")
	}
	f, err := os.CreateTemp(directory, ".netcap-aggregate-*.sqlite")
	if err != nil {
		return nil, fmt.Errorf("create aggregate storage: %w", err)
	}
	path := f.Name()
	if err = f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	path = absolute
	s := &Store{path: path, cache: map[string]*list.Element{}, dirty: map[string]*entry{}, index: newKeyIndex(), statements: map[string]*sql.Stmt{}, cancel: cancel, health: Health{LimitBytes: limit}}
	uriPath := filepath.ToSlash(path)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	uri := (&url.URL{Scheme: "file", Path: uriPath}).String()
	s.db, err = sql.Open("sqlite", uri)
	if err == nil {
		s.db.SetMaxOpenConns(1)
		// Keep the upper B-tree levels hot across interleaved flow lookups.
		cacheKiB := min(int64(65536), max(int64(1024), limit>>11))
		_, err = s.db.Exec(fmt.Sprintf(`PRAGMA page_size=16384; PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-%d; PRAGMA mmap_size=0; PRAGMA temp_store=FILE; CREATE TABLE state (key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID`, cacheKiB))
	}
	if err == nil {
		s.conn, err = s.db.Conn(context.Background())
	}
	if err == nil {
		_, err = s.conn.ExecContext(context.Background(), "BEGIN")
	}
	if err != nil {
		if s.conn != nil {
			_ = s.conn.Close()
		}
		if s.db != nil {
			_ = s.db.Close()
		}
		_ = os.Remove(path)
		return nil, fmt.Errorf("initialize aggregate storage: %w", err)
	}
	return s, nil
}

func charge(e *entry) int64 { return entryCharge(e.key, e.value) }

func entryCharge(key string, value []byte) int64 { return int64(len(key) + len(value) + 256) }

func (s *Store) fail(err error) error {
	if err != nil && s.err == nil {
		s.err = fmt.Errorf("aggregate state: %w", err)
		if s.cancel != nil {
			s.cancel()
		}
	}
	return s.err
}

func (s *Store) Do(fn func(*Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("aggregate storage is closed")
	}
	if s.err != nil {
		return s.err
	}
	return s.fail(fn(&Tx{store: s}))
}

func (s *Store) write(e *entry) error {
	if !e.dirty {
		return nil
	}
	statement, err := s.statement(`INSERT INTO state(key,value) VALUES(?,coalesce(?,x'')) ON CONFLICT(key) DO UPDATE SET value=excluded.value`)
	if err != nil {
		return err
	}
	if _, err := statement.Exec(e.key, e.value); err != nil {
		return err
	}
	e.dirty = false
	delete(s.dirty, e.key)
	s.health.DiskWrites++
	s.diskKey(e.key, true)
	return nil
}

// Append-only Bloom filter: deletions can cause extra reads, never a missed row.
// Probe four bits in one word to keep random access bounded to one cache line.
func (s *Store) diskKey(key string, insert bool) bool {
	if len(s.diskKeys) == 0 {
		return true
	}
	h := maphash.String(s.seed, key)
	w := &s.diskKeys[(h>>24)%uint64(len(s.diskKeys))]
	mask := uint64(1)<<(h&63) | uint64(1)<<((h>>6)&63) | uint64(1)<<((h>>12)&63) | uint64(1)<<((h>>18)&63)
	if insert {
		*w |= mask
	}
	return *w&mask == mask
}

// All callers hold mu. Query text comes only from the fixed internal SQL shapes.
func (s *Store) statement(query string) (*sql.Stmt, error) {
	if statement := s.statements[query]; statement != nil {
		return statement, nil
	}
	statement, err := s.conn.PrepareContext(context.Background(), query)
	if err != nil {
		return nil, err
	}
	s.statements[query] = statement
	s.health.PreparedStatements++
	return statement, nil
}

// uncache drops a cached entry without writing it.
func (s *Store) uncache(element *list.Element) {
	e := element.Value.(*entry)
	s.health.ResidentBytes -= charge(e)
	s.lru.Remove(element)
	delete(s.cache, e.key)
	delete(s.dirty, e.key)
	s.index.remove(e.key)
}

// remember caches a value, evicting least recently used entries over the
// byte budget. Cold entries join at the eviction end.
func (s *Store) remember(key string, value []byte, dirty, cold bool) error {
	wasDirty, indexed := false, false
	if element := s.cache[key]; element != nil {
		old := element.Value.(*entry)
		wasDirty, indexed = old.dirty, true
		dirty = dirty || old.dirty
		s.health.ResidentBytes -= charge(old)
		s.lru.Remove(element)
		delete(s.cache, key)
		delete(s.dirty, key)
	}
	e := &entry{key: key, value: value, dirty: dirty}
	cost := charge(e)
	if cost > s.health.LimitBytes {
		if indexed {
			s.index.remove(key)
		}
		if err := s.spill(); err != nil {
			return err
		}
		return s.write(e)
	}
	for s.health.ResidentBytes+cost > s.health.LimitBytes || s.spilled && len(s.cache) >= maxSpilledEntries {
		if !s.spilled {
			if err := s.spill(); err != nil {
				return err
			}
			continue
		}
		oldest := s.lru.Back()
		if err := s.write(oldest.Value.(*entry)); err != nil {
			return err
		}
		s.uncache(oldest)
		s.health.Evictions++
	}
	if cold {
		s.cache[key] = s.lru.PushBack(e)
	} else {
		s.cache[key] = s.lru.PushFront(e)
	}
	if !indexed {
		s.index.insert(key)
	}
	if dirty {
		s.dirty[key] = e
		// In memory mode the key index orders the dirty set for spill();
		// logging there re-sorted the whole dirty set every 16,384 new keys.
		if !wasDirty && s.spilled {
			s.logDirty(key)
		}
	}
	s.health.ResidentBytes += cost
	s.health.PeakBytes = max(s.health.PeakBytes, s.health.ResidentBytes)
	return nil
}

// maxSpilledEntries bounds the cache once the store has spilled.
const maxSpilledEntries = 4096

// spill switches to write-back mode: one pass in key-index order writes every
// dirty entry, then the least recently used clean entries are dropped down to
// maxSpilledEntries.
func (s *Store) spill() error {
	if s.spilled {
		return nil
	}
	s.spilled = true
	if s.health.LimitBytes >= 8<<20 {
		s.seed = maphash.MakeSeed()
		s.diskKeys = make([]uint64, min(s.health.LimitBytes/32, 4<<20))
	}
	for n := s.index.atLeast(""); n != nil; n = n.next[0] {
		if e := s.dirty[n.key]; e != nil {
			if err := s.write(e); err != nil {
				// Index what is still dirty so a later range read retries it.
				s.rebuildDirtyKeys()
				return err
			}
		}
	}
	for len(s.cache) > maxSpilledEntries {
		s.uncache(s.lru.Back())
		s.health.Evictions++
	}
	return nil
}

// cachedValue returns an owned copy of a cached value.
func (s *Store) cachedValue(key string) []byte {
	return append([]byte(nil), s.cache[key].Value.(*entry).value...)
}

func (t *Tx) Get(key string) ([]byte, bool, error) {
	s := t.store
	if element := s.cache[key]; element != nil {
		s.lru.MoveToFront(element)
		return append([]byte(nil), element.Value.(*entry).value...), true, nil
	}
	if !s.spilled || !s.diskKey(key, false) {
		return nil, false, nil
	}
	var value []byte
	statement, err := s.statement(`SELECT value FROM state WHERE key=?`)
	if err != nil {
		return nil, false, err
	}
	err = statement.QueryRow(key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	s.health.DiskReads++
	if len(value) != 0 && entryCharge(key, value) > s.health.LimitBytes {
		// Scan into []byte already gives the caller an owned copy.
		return value, true, nil
	}
	if err = s.remember(key, value, false, false); err != nil {
		return nil, false, err
	}
	return append([]byte(nil), value...), true, nil
}

func (t *Tx) Put(key string, value []byte) error {
	if len(value) != 0 && entryCharge(key, value) > t.store.health.LimitBytes {
		// Oversized values are written synchronously and never enter the cache.
		return t.store.remember(key, value, true, false)
	}
	return t.store.remember(key, append([]byte(nil), value...), true, false)
}

func (t *Tx) Delete(prefix string) error {
	s := t.store
	if s.spilled {
		statement, err := s.statement(`DELETE FROM state WHERE key>=? AND key<?`)
		if err != nil {
			return err
		}
		if _, err := statement.Exec(prefix, prefixEnd(prefix)); err != nil {
			return err
		}
	}
	for n := s.index.atLeast(prefix); n != nil && strings.HasPrefix(n.key, prefix); {
		next := n.next[0]
		s.uncache(s.cache[n.key])
		n = next
	}
	return nil
}

func (t *Tx) DeleteKey(key string) error {
	s := t.store
	if s.spilled {
		statement, err := s.statement(`DELETE FROM state WHERE key=?`)
		if err != nil {
			return err
		}
		if _, err := statement.Exec(key); err != nil {
			return err
		}
	}
	if element := s.cache[key]; element != nil {
		s.uncache(element)
	}
	return nil
}

func (t *Tx) Count(prefix string) (int64, error) {
	if !t.store.spilled {
		var count int64
		for n := t.store.index.atLeast(prefix); n != nil && n.key < prefixEnd(prefix); n = n.next[0] {
			count++
		}
		return count, nil
	}
	if err := t.flushPrefix(prefix); err != nil {
		return 0, err
	}
	var count int64
	statement, err := t.store.statement(`SELECT count(*) FROM state WHERE key>=? AND key<?`)
	if err != nil {
		return 0, err
	}
	err = statement.QueryRow(prefix, prefixEnd(prefix)).Scan(&count)
	return count, err
}

func prefixEnd(prefix string) string { return prefix + "\xff" }

// Find selects the nearest key in prefix's range, optionally bounded above.
// It merges dirty cache entries with persisted rows without flushing the cache.
func (t *Tx) Find(prefix, upper string, descending bool) (string, []byte, bool, error) {
	s := t.store
	if !s.spilled {
		cached := s.nearestCached(prefix, upper, descending)
		if cached == nil {
			return "", nil, false, nil
		}
		return cached.key, s.cachedValue(cached.key), true, nil
	}
	query := `SELECT key,value FROM state WHERE key>=? AND key<?`
	args := []any{prefix, prefixEnd(prefix)}
	if upper != "" {
		query += ` AND key<=?`
		args = append(args, upper)
	}
	if descending {
		query += ` ORDER BY key DESC LIMIT 1`
	} else {
		query += ` ORDER BY key LIMIT 1`
	}
	var key string
	var value []byte
	statement, err := s.statement(query)
	if err != nil {
		return "", nil, false, err
	}
	err = statement.QueryRow(args...).Scan(&key, &value)
	found := err == nil
	if found {
		s.health.DiskReads++
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, err
	}
	// A cached key at least as near replaces the row: the cache is newer.
	if n := s.nearestCached(prefix, upper, descending); n != nil && (!found || descending && n.key >= key || !descending && n.key <= key) {
		key, value, found = n.key, s.cache[n.key].Value.(*entry).value, true
	}
	return key, append([]byte(nil), value...), found, nil
}

// nearestCached is Find over the cache alone.
func (s *Store) nearestCached(prefix, upper string, descending bool) *indexNode {
	end := prefixEnd(prefix)
	if descending {
		n := s.index.lessThan(end)
		if upper != "" && upper < end {
			n = s.index.atMost(upper)
		}
		if n != nil && n.key >= prefix {
			return n
		}
		return nil
	}
	n := s.index.atLeast(prefix)
	if n != nil && n.key < end && (upper == "" || n.key <= upper) {
		return n
	}
	return nil
}

// nextCached is the first cached key after after (or from prefix when first)
// and below prefix's end, as Next's SQL selects it.
func (s *Store) nextCached(prefix, after string, first bool) *indexNode {
	n := s.index.after(after)
	if first {
		n = s.index.atLeast(prefix)
	}
	if n != nil && n.key < prefixEnd(prefix) {
		return n
	}
	return nil
}

// bulkFlushDirty is the dirty count above which a range read also cleans the
// rest of the cache.
const bulkFlushDirty = 1024

// flushPrefix writes dirty cache entries in prefix's range once the store has
// spilled. A range read needs only those; flushing the whole cache made every
// stream read write thousands of unrelated entries. Past bulkFlushDirty it does
// clean the rest, in one key-ordered pass: otherwise each eviction pays a
// single-row write under the lock, which dominates captures with many short
// flows. A pass cannot repeat until as many entries are dirty again, so every
// entry it writes is paid for by a Put.
func (t *Tx) flushPrefix(prefix string) error {
	if !t.store.spilled {
		return nil // memory mode never writes; spill() flushes everything at once
	}
	if err := t.flushRange(prefix); err != nil {
		return err
	}
	if len(t.store.dirty) > bulkFlushDirty {
		return t.flushRange("")
	}
	return nil
}

// flushRange writes the dirty entries under prefix. The sorted key index finds
// them in O(log n): scanning the dirty map on every read made teardown over
// thousands of hosts quadratic.
func (t *Tx) flushRange(prefix string) error {
	s := t.store
	if len(s.dirty) == 0 {
		s.dirtyKeys, s.dirtyLog = s.dirtyKeys[:0], s.dirtyLog[:0]
		return nil
	}
	s.mergeDirtyLog()
	if len(s.dirtyKeys) > 4*len(s.dirty)+1024 {
		s.rebuildDirtyKeys()
	}
	first, _ := slices.BinarySearch(s.dirtyKeys, prefix)
	end := first
	var err error
	for ; end < len(s.dirtyKeys) && strings.HasPrefix(s.dirtyKeys[end], prefix); end++ {
		if e := s.dirty[s.dirtyKeys[end]]; e != nil {
			if err = s.write(e); err != nil {
				break
			}
		}
	}
	s.dirtyKeys = slices.Delete(s.dirtyKeys, first, end)
	return err
}

// dirtyLogLimit bounds dirtyLog when no range read merges it.
const dirtyLogLimit = 16 << 10

// logDirty records a key that just became dirty. Keys that stay dirty are
// already indexed.
func (s *Store) logDirty(key string) {
	s.dirtyLog = append(s.dirtyLog, key)
	if len(s.dirtyLog) >= dirtyLogLimit {
		s.rebuildDirtyKeys()
	}
}

// mergeDirtyLog folds the logged keys into the sorted index. Duplicates and
// keys that were written since are harmless: flushRange skips them.
func (s *Store) mergeDirtyLog() {
	logged := len(s.dirtyLog)
	if logged == 0 {
		return
	}
	slices.Sort(s.dirtyLog)
	n := len(s.dirtyKeys)
	s.dirtyKeys = slices.Grow(s.dirtyKeys, logged)[:n+logged]
	i, j := n-1, logged-1
	for k := n + logged - 1; j >= 0; k-- {
		if i >= 0 && s.dirtyKeys[i] > s.dirtyLog[j] {
			s.dirtyKeys[k] = s.dirtyKeys[i]
			i--
		} else {
			s.dirtyKeys[k] = s.dirtyLog[j]
			j--
		}
	}
	s.dirtyLog = s.dirtyLog[:0]
}

// rebuildDirtyKeys drops stale and duplicate keys.
func (s *Store) rebuildDirtyKeys() {
	s.dirtyKeys = s.dirtyKeys[:0]
	for key := range s.dirty {
		s.dirtyKeys = append(s.dirtyKeys, key)
	}
	slices.Sort(s.dirtyKeys)
	s.dirtyLog = s.dirtyLog[:0]
}

// PutRows writes new rows straight to storage, bypassing the cache. It is for
// append-only bulk data that would otherwise evict hot state one row at a
// time; rows replace cached values for the same keys.
func (t *Tx) PutRows(rows []Row) error {
	s := t.store
	if !s.spilled {
		// Cold: these rows are evicted before any hot state.
		for _, row := range rows {
			if err := s.remember(row.Key, append([]byte(nil), row.Value...), true, true); err != nil {
				return err
			}
		}
		return nil
	}
	for len(rows) > 0 {
		n := min(len(rows), BatchRows)
		query := `INSERT INTO state(key,value) VALUES(?,coalesce(?,x''))` + strings.Repeat(`,(?,coalesce(?,x''))`, n-1) + ` ON CONFLICT(key) DO UPDATE SET value=excluded.value`
		statement, err := s.statement(query)
		if err != nil {
			return err
		}
		args := make([]any, 0, 2*n)
		for _, row := range rows[:n] {
			if element := s.cache[row.Key]; element != nil {
				s.uncache(element)
			}
			args = append(args, row.Key, row.Value)
		}
		if _, err := statement.Exec(args...); err != nil {
			return err
		}
		s.health.DiskWrites += uint64(n)
		for _, row := range rows[:n] {
			s.diskKey(row.Key, true)
		}
		rows = rows[n:]
	}
	return nil
}

// Next returns one ordered row after flushing pending writes. An empty after
// starts at prefix. Callers can release Do's lock between successive records.
func (t *Tx) Next(prefix, after string) (string, []byte, bool, error) {
	if !t.store.spilled {
		n := t.store.nextCached(prefix, after, after == "")
		if n == nil {
			return "", nil, false, nil
		}
		return n.key, t.store.cachedValue(n.key), true, nil
	}
	if err := t.flushPrefix(prefix); err != nil {
		return "", nil, false, err
	}
	query := `SELECT key,value FROM state WHERE key>? AND key<? ORDER BY key LIMIT 1`
	if after == "" {
		after = prefix
		query = `SELECT key,value FROM state WHERE key>=? AND key<? ORDER BY key LIMIT 1`
	}
	var key string
	var value []byte
	statement, err := t.store.statement(query)
	if err != nil {
		return "", nil, false, err
	}
	err = statement.QueryRow(after, prefixEnd(prefix)).Scan(&key, &value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, nil
	}
	if err != nil {
		return "", nil, false, err
	}
	t.store.health.DiskReads++
	return key, value, true, nil
}

func (t *Tx) Last(prefix string) (string, []byte, bool, error) {
	if !t.store.spilled {
		n := t.store.nearestCached(prefix, "", true)
		if n == nil {
			return "", nil, false, nil
		}
		return n.key, t.store.cachedValue(n.key), true, nil
	}
	if err := t.flushPrefix(prefix); err != nil {
		return "", nil, false, err
	}
	var key string
	var value []byte
	statement, err := t.store.statement(`SELECT key,value FROM state WHERE key>=? AND key<? ORDER BY key DESC LIMIT 1`)
	if err != nil {
		return "", nil, false, err
	}
	err = statement.QueryRow(prefix, prefixEnd(prefix)).Scan(&key, &value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, nil
	}
	if err != nil {
		return "", nil, false, err
	}
	t.store.health.DiskReads++
	return key, value, true, nil
}

// Each visits an ordered range with one row resident at a time. The callback may
// replace the same key; it must not add keys to the range being visited.
func (t *Tx) Each(prefix string, fn func(string, []byte) error) error {
	last, first := prefix, true
	for !t.store.spilled {
		n := t.store.nextCached(prefix, last, first)
		if n == nil {
			return nil
		}
		key := n.key
		if err := fn(key, t.store.cachedValue(key)); err != nil {
			return err
		}
		last, first = key, false
	}
	// The store spilled, possibly inside a callback: continue from the file.
	if err := t.flushPrefix(prefix); err != nil {
		return err
	}
	for {
		query := `SELECT key,value FROM state WHERE key>? AND key<? ORDER BY key LIMIT 1`
		if first {
			query = `SELECT key,value FROM state WHERE key>=? AND key<? ORDER BY key LIMIT 1`
		}
		var key string
		var value []byte
		statement, err := t.store.statement(query)
		if err != nil {
			return err
		}
		err = statement.QueryRow(last, prefixEnd(prefix)).Scan(&key, &value)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		t.store.health.DiskReads++
		if element := t.store.cache[key]; element != nil {
			value = append([]byte(nil), element.Value.(*entry).value...)
		}
		if err = fn(key, value); err != nil {
			return err
		}
		last, first = key, false
	}
}

func (s *Store) Error() error { s.mu.Lock(); defer s.mu.Unlock(); return s.err }

func (s *Store) Health() Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.health
	if info, err := os.Stat(s.path); err == nil {
		h.DatabaseBytes = info.Size()
	}
	return h
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.err
	}
	s.closed = true
	var statementError error
	for _, statement := range s.statements {
		statementError = errors.Join(statementError, statement.Close())
	}
	s.statements = nil
	// This is scratch storage, not a recovery log. No capture state is reused.
	_, err := s.conn.ExecContext(context.Background(), "ROLLBACK")
	err = errors.Join(statementError, err, s.conn.Close(), s.db.Close(), os.Remove(s.path))
	s.cache = nil
	s.dirty = nil
	s.index = newKeyIndex()
	s.dirtyKeys, s.dirtyLog = nil, nil
	s.lru.Init()
	s.health.ResidentBytes = 0
	return errors.Join(s.err, err)
}
