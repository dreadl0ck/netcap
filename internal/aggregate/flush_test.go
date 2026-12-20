package aggregate

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// forceSpill puts a store in write-back mode, as its first eviction would.
func forceSpill(s *Store) { s.spilled = true }

// checkDirtyIndex verifies the invariants flushPrefix and spill rely on: once
// spilled the dirty-key index is sorted and covers every dirty key; before, the
// key index covers every cached key and nothing is logged.
func checkDirtyIndex(t *testing.T, s *Store) {
	t.Helper()
	for key := range s.cache {
		if n := s.index.atLeast(key); n == nil || n.key != key {
			t.Fatalf("cached key %q is missing from the key index", key)
		}
	}
	if !s.spilled {
		if len(s.dirtyKeys)+len(s.dirtyLog) != 0 {
			t.Fatal("memory mode logged dirty keys")
		}
		return
	}
	if !slices.IsSorted(s.dirtyKeys) {
		t.Fatal("dirty key index is not sorted")
	}
	indexed := make(map[string]bool, len(s.dirtyKeys)+len(s.dirtyLog))
	for _, key := range s.dirtyKeys {
		indexed[key] = true
	}
	for _, key := range s.dirtyLog {
		indexed[key] = true
	}
	for key, e := range s.dirty {
		if !e.dirty || s.cache[key] == nil || s.cache[key].Value.(*entry) != e {
			t.Fatalf("dirty map and cache disagree about %q", key)
		}
		if !indexed[key] {
			t.Fatalf("dirty key %q is missing from the index", key)
		}
	}
	for key, element := range s.cache {
		if e := element.Value.(*entry); e.dirty && s.dirty[key] != e {
			t.Fatalf("dirty cache entry %q is not in the dirty map", key)
		}
	}
}

func TestFlushPrefixWritesOnlyTheQueriedRange(t *testing.T) {
	s, err := Open(t.TempDir(), 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	forceSpill(s)
	if err = s.Do(func(tx *Tx) error {
		for i := range 300 {
			for _, ns := range []string{"a/", "b/"} {
				if err := tx.Put(fmt.Sprintf("%s%03d", ns, i), []byte("v")); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if writes := s.Health().DiskWrites; writes != 0 {
		t.Fatalf("writes before any range read: %d", writes)
	}
	for _, step := range []struct {
		prefix string
		count  int64
		writes uint64
	}{
		{"a/", 300, 300},  // only a/ is flushed: 600 dirty entries are below the bulk threshold
		{"a/", 300, 300},  // nothing is dirty in a/ any more
		{"c/", 0, 300},    // a range with no dirty entries writes nothing
		{"b/00", 10, 310}, // b/000..b/009
		{"b/", 300, 600},  // the rest of b/
		{"", 600, 600},    // everything is clean
		{"a/0", 100, 600}, // already persisted
	} {
		var count int64
		if err = s.Do(func(tx *Tx) error {
			var err error
			count, err = tx.Count(step.prefix)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if writes := s.Health().DiskWrites; count != step.count || writes != step.writes {
			t.Fatalf("Count(%q) = %d with %d writes, want %d with %d", step.prefix, count, writes, step.count, step.writes)
		}
		checkDirtyIndex(t, s)
		// Flushed keys leave the index instead of waiting for a compaction.
		if len(s.dirtyKeys) != len(s.dirty) || len(s.dirtyLog) != 0 {
			t.Fatalf("index holds %d keys (+%d logged) for %d dirty entries", len(s.dirtyKeys), len(s.dirtyLog), len(s.dirty))
		}
	}
}

// Above bulkFlushDirty, one read cleans every dirty entry, in a single pass
// that writes each once; below it, unrelated entries stay cached dirty.
func TestFlushPrefixCleansTheCacheOnceAQuarterIsDirty(t *testing.T) {
	s, err := Open(t.TempDir(), 64<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	forceSpill(s)
	put := func(prefix string, n int) {
		t.Helper()
		if err := s.Do(func(tx *Tx) error {
			for i := range n {
				if err := tx.Put(fmt.Sprintf("%s%05d", prefix, i), []byte("v")); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(prefix string) {
		t.Helper()
		if err := s.Do(func(tx *Tx) error { _, err := tx.Count(prefix); return err }); err != nil {
			t.Fatal(err)
		}
	}
	put("a/", bulkFlushDirty)
	read("zzz/")
	if h := s.Health(); h.DiskWrites != 0 || len(s.dirty) != bulkFlushDirty {
		t.Fatalf("a read below the threshold wrote %d entries", h.DiskWrites)
	}
	put("b/", 1)
	read("zzz/")
	if h := s.Health(); h.DiskWrites != bulkFlushDirty+1 || len(s.dirty) != 0 {
		t.Fatalf("pass wrote %d of %d dirty entries, %d still dirty", h.DiskWrites, bulkFlushDirty+1, len(s.dirty))
	}
	checkDirtyIndex(t, s)
	// The pass needs bulkFlushDirty new dirty entries before it repeats.
	put("c/", bulkFlushDirty)
	read("zzz/")
	if h := s.Health(); h.DiskWrites != bulkFlushDirty+1 {
		t.Fatalf("a second pass ran after only %d new dirty entries", bulkFlushDirty)
	}
	read("c/")
	if h := s.Health(); h.DiskWrites != 2*bulkFlushDirty+1 {
		t.Fatalf("the queried range was not written: %d writes", h.DiskWrites)
	}
}

func TestRangeReadsAgreeWithModelUnderEvictionAndDeletes(t *testing.T) {
	namespaces := []string{"host/base/", "host/fields/a/sni/", "host/fields/a/ports/src/", "host/fields/b/sni/", "dev/base/", "dev/ip/", "dpi/packets/"}
	prefixes := []string{"", "host/", "host/fields/", "host/fields/a/", "host/fields/a/sni/", "host/base/", "dev/", "dev/ip/", "dpi/", "zzz/"}
	deletable := []string{"host/fields/b/", "dpi/", "dev/ip/"}
	// 2048 bytes holds a handful of entries and evicts constantly; the large
	// limit keeps hundreds of entries dirty across merges, and the wide key
	// space lets the dirty count cross the bulk threshold.
	// Unforced runs start in memory mode: 1 MiB holds the 60-key space and
	// 256 KiB spills partway through the 900-key one.
	for _, config := range []struct {
		limit int64
		keys  int
		spill bool
	}{{2048, 60, false}, {1 << 20, 60, false}, {256 << 10, 900, false}, {1 << 20, 60, true}, {1 << 20, 900, true}} {
		limit := config.limit
		t.Run(fmt.Sprintf("%d/%d/spill=%v", limit, config.keys, config.spill), func(t *testing.T) {
			s, err := Open(t.TempDir(), limit, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if config.spill {
				forceSpill(s)
			}
			spilledAt := -1
			rng := rand.New(rand.NewPCG(1621, uint64(limit)))
			model := map[string]string{}
			pick := func(list []string) string { return list[rng.IntN(len(list))] }
			randomKey := func() string { return pick(namespaces) + fmt.Sprintf("%03d", rng.IntN(config.keys)) }
			keysUnder := func(prefix string) []string {
				var keys []string
				for key := range model {
					if strings.HasPrefix(key, prefix) {
						keys = append(keys, key)
					}
				}
				slices.Sort(keys)
				return keys
			}
			bulkPasses := 0
			steps := 5000
			if config.keys > 600 {
				steps = 2800
			}
			for step := range steps {
				if config.keys > 600 && step%700 == 350 {
					// A burst of writes pushes the dirty count over the bulk threshold.
					if err := s.Do(func(tx *Tx) error {
						for range 1500 {
							key, value := randomKey(), fmt.Sprintf("burst%d", step)
							model[key] = value
							if err := tx.Put(key, []byte(value)); err != nil {
								return err
							}
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					checkDirtyIndex(t, s)
				}
				prefix := pick(prefixes)
				dirtyBefore := len(s.dirty)
				err := s.Do(func(tx *Tx) error {
					switch op := rng.IntN(100); {
					case op < 50:
						key, value := randomKey(), fmt.Sprintf("v%d", step)
						if rng.IntN(40) == 0 {
							value += strings.Repeat("x", 1900) // larger than the small limit's budget
						}
						model[key] = value
						return tx.Put(key, []byte(value))
					case op < 57:
						key := randomKey()
						delete(model, key)
						return tx.DeleteKey(key)
					case op < 59:
						victim := pick(deletable)
						for _, key := range keysUnder(victim) {
							delete(model, key)
						}
						return tx.Delete(victim)
					case op < 65:
						rows := map[string]string{}
						for range 1 + rng.IntN(40) {
							rows[randomKey()] = fmt.Sprintf("row%d", step)
						}
						batch := make([]Row, 0, len(rows))
						for key, value := range rows {
							batch = append(batch, Row{Key: key, Value: []byte(value)})
							model[key] = value
						}
						slices.SortFunc(batch, func(a, b Row) int { return strings.Compare(a.Key, b.Key) })
						return tx.PutRows(batch)
					case op < 70:
						key := randomKey()
						value, found, err := tx.Get(key)
						if err != nil {
							return err
						}
						if want, ok := model[key]; found != ok || string(value) != want {
							return fmt.Errorf("Get(%q) = %q,%v; want %q,%v", key, value, found, want, ok)
						}
						return nil
					case op < 78:
						count, err := tx.Count(prefix)
						if err == nil && int(count) != len(keysUnder(prefix)) {
							err = fmt.Errorf("Count(%q) = %d, want %d", prefix, count, len(keysUnder(prefix)))
						}
						return err
					case op < 86:
						want := keysUnder(prefix)
						key, value, found, err := tx.Last(prefix)
						if err != nil {
							return err
						}
						if found != (len(want) > 0) || found && (key != want[len(want)-1] || string(value) != model[key]) {
							return fmt.Errorf("Last(%q) = %q,%v; want %v", prefix, key, found, want)
						}
						return nil
					case op < 92:
						want := keysUnder(prefix)
						after := ""
						if len(want) > 0 && rng.IntN(2) == 0 {
							after = want[rng.IntN(len(want))]
						}
						expected := ""
						for _, key := range want {
							if key > after {
								expected = key
								break
							}
						}
						key, value, found, err := tx.Next(prefix, after)
						if err != nil {
							return err
						}
						if found != (expected != "") || found && (key != expected || string(value) != model[key]) {
							return fmt.Errorf("Next(%q,%q) = %q,%v; want %q", prefix, after, key, found, expected)
						}
						return nil
					default:
						want := keysUnder(prefix)
						walk := tx.EachStable
						if rng.IntN(2) == 0 {
							walk = tx.Each
						}
						var got []string
						err := walk(prefix, func(key string, value []byte) error {
							got = append(got, key)
							if string(value) != model[key] {
								return fmt.Errorf("%q = %q, want %q", key, value, model[key])
							}
							return nil
						})
						if err == nil && !slices.Equal(got, want) {
							err = fmt.Errorf("range %q visited %d keys, want %d", prefix, len(got), len(want))
						}
						return err
					}
				})
				if err != nil {
					t.Fatalf("step %d: %v", step, err)
				}
				if !s.spilled && (s.health.DiskReads != 0 || s.health.DiskWrites != 0) {
					t.Fatalf("step %d: memory mode touched the file", step)
				}
				if s.spilled && spilledAt < 0 {
					spilledAt = step
				}
				if dirtyBefore > bulkFlushDirty && len(s.dirty) == 0 {
					bulkPasses++
				}
				// The full check walks the whole cache, so the wide run samples it.
				if config.keys <= 600 || step%20 == 0 {
					checkDirtyIndex(t, s)
				}
			}
			checkDirtyIndex(t, s)
			if config.spill && config.keys > 600 && bulkPasses == 0 {
				t.Fatal("the model run never reached the bulk threshold")
			}
			if !config.spill && config.keys > 600 && spilledAt <= 0 {
				t.Fatalf("the memory-mode run spilled at step %d; it must cross over partway", spilledAt)
			}
			if !config.spill && limit > 1<<16 && config.keys < 600 && s.spilled {
				t.Fatal("a key space within the budget spilled")
			}
		})
	}
}

func TestDirtyLogStaysBoundedWithoutRangeReads(t *testing.T) {
	s, err := Open(t.TempDir(), 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	total := 3 * dirtyLogLimit
	if err = s.Do(func(tx *Tx) error {
		for i := range total {
			if err := tx.Put(fmt.Sprintf("k/%06d", i), []byte("v")); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(s.dirtyLog) >= dirtyLogLimit || len(s.dirtyKeys) > 4096 {
		t.Fatalf("unbounded index: %d logged, %d sorted", len(s.dirtyLog), len(s.dirtyKeys))
	}
	checkDirtyIndex(t, s)
	if err = s.Do(func(tx *Tx) error {
		count, err := tx.Count("k/")
		if err == nil && int(count) != total {
			err = fmt.Errorf("persisted %d of %d keys", count, total)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	checkDirtyIndex(t, s)
}

// A failed write must leave the failed key indexed so a later read retries it.
func TestFlushPrefixFailureKeepsDirtyKeysIndexed(t *testing.T) {
	s, err := Open(t.TempDir(), 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	forceSpill(s)
	if err = s.Do(func(tx *Tx) error {
		for _, key := range []string{"k/1", "k/2", "k/3", "z/1"} {
			if err := tx.Put(key, []byte("v")); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = s.conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err = s.Do(func(tx *Tx) error { _, err := tx.Count("k/"); return err }); err == nil {
		t.Fatal("write failure was swallowed")
	}
	checkDirtyIndex(t, s)
	if len(s.dirty) != 4 {
		t.Fatalf("%d dirty entries after a failed flush, want 4", len(s.dirty))
	}
	if err = s.Close(); err == nil {
		t.Fatal("Close lost the storage failure")
	}
}

// Range reads over a prefix with no dirty entries must not walk the unrelated
// dirty set: the v0.16.14 scan made teardown over thousands of hosts quadratic.
// The sizes stay below the bulk threshold, which would clean the cache on the first read.
func TestFlushPrefixCostIgnoresUnrelatedDirtyEntries(t *testing.T) {
	perCall := func(dirty int) time.Duration {
		s, err := Open(t.TempDir(), 64<<20, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		forceSpill(s)
		best := time.Hour
		if err = s.Do(func(tx *Tx) error {
			for i := range dirty {
				if err := tx.Put(fmt.Sprintf("dirty/%05d", i), []byte("v")); err != nil {
					return err
				}
			}
			for range 5 {
				start := time.Now()
				for range 2000 {
					if err := tx.flushPrefix("absent/"); err != nil {
						return err
					}
				}
				best = min(best, time.Since(start)/2000)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return best
	}
	// Scanning costs ~64x more with 1024 dirty keys than with 16; a binary
	// search costs about 2x. Retry so one noisy sample cannot fail the build.
	var small, large time.Duration
	for range 3 {
		small, large = max(perCall(16), time.Nanosecond), perCall(bulkFlushDirty)
		if large < 12*small {
			return
		}
	}
	t.Fatalf("flushPrefix cost grows with unrelated dirty entries: %v with 16, %v with %d", small, large, bulkFlushDirty)
}
