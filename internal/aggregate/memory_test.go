package aggregate

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// Until the budget forces a row out, the file is empty and no operation needs
// SQL: DS-12/H-28 paid page reads and writes for state that fit the budget.
func TestMemoryModeIssuesNoSQL(t *testing.T) {
	s, err := Open(t.TempDir(), 32<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// 20k entries: five times the entry cap that used to force spilling.
	if err = s.Do(func(tx *Tx) error {
		for i := range 20000 {
			if err := tx.Put(fmt.Sprintf("conn/%05d", i), []byte("state")); err != nil {
				return err
			}
		}
		if err := tx.PutRows([]Row{{"rows/1", []byte("a")}, {"rows/2", []byte("b")}}); err != nil {
			return err
		}
		if _, found, err := tx.Get("conn/absent"); err != nil || found {
			return fmt.Errorf("miss: %v %v", found, err)
		}
		if n, err := tx.Count("conn/"); err != nil || n != 20000 {
			return fmt.Errorf("Count = %d %v", n, err)
		}
		if key, _, _, err := tx.Next("conn/", "conn/00041"); err != nil || key != "conn/00042" {
			return fmt.Errorf("Next = %q %v", key, err)
		}
		if key, _, _, err := tx.Last("conn/"); err != nil || key != "conn/19999" {
			return fmt.Errorf("Last = %q %v", key, err)
		}
		if key, _, _, err := tx.Find("conn/", "conn/00500x", true); err != nil || key != "conn/00500" {
			return fmt.Errorf("Find = %q %v", key, err)
		}
		if rows, err := tx.NextBatch("rows/", ""); err != nil || len(rows) != 2 || string(rows[1].Value) != "b" {
			return fmt.Errorf("NextBatch = %v %v", rows, err)
		}
		visited := 0
		if err := tx.EachStable("conn/1", func(string, []byte) error { visited++; return nil }); err != nil || visited != 10000 {
			return fmt.Errorf("EachStable visited %d: %v", visited, err)
		}
		if err := tx.DeleteKey("conn/00000"); err != nil {
			return err
		}
		return tx.Delete("rows/")
	}); err != nil {
		t.Fatal(err)
	}
	h := s.Health()
	if h.DiskReads != 0 || h.DiskWrites != 0 || h.Evictions != 0 || h.PreparedStatements != 0 || s.spilled {
		t.Fatalf("memory mode used the file: %+v", h)
	}
}

// A callback that pushes the store over its budget makes it spill while a range
// is being visited; the walk must continue from the file without skipping or
// repeating a key.
func TestRangeWalkSurvivesSpillInsideCallback(t *testing.T) {
	for _, stable := range []bool{false, true} {
		s, err := Open(t.TempDir(), 64<<10, nil)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		if err = s.Do(func(tx *Tx) error {
			for i := range 100 {
				key := fmt.Sprintf("walk/%03d", i)
				want = append(want, key)
				if err := tx.Put(key, []byte(key)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		var got []string
		if err = s.Do(func(tx *Tx) error {
			walk := tx.Each
			if stable {
				walk = tx.EachStable
			}
			return walk("walk/", func(key string, value []byte) error {
				if string(value) != key {
					return fmt.Errorf("%q = %q", key, value)
				}
				got = append(got, key)
				if key == "walk/010" {
					// Unrelated state until the budget forces the first spill.
					for i := 0; !s.spilled; i++ {
						if err := tx.Put(fmt.Sprintf("other/%03d", i), make([]byte, 1024)); err != nil {
							return err
						}
					}
				}
				return nil
			})
		}); err != nil {
			t.Fatal(err)
		}
		if !s.spilled {
			t.Fatal("the callback did not make the store spill")
		}
		if !slices.Equal(got, want) {
			t.Fatalf("stable=%v visited %d keys, want %d", stable, len(got), len(want))
		}
		_ = s.Close()
	}
}

func TestKeyIndexAgreesWithSortedModel(t *testing.T) {
	x := newKeyIndex()
	model := map[string]bool{}
	rng := rand.New(rand.NewPCG(12, 14))
	key := func() string { return fmt.Sprintf("%c/%02d", 'a'+rng.IntN(3), rng.IntN(40)) }
	for step := range 20000 {
		k := key()
		if rng.IntN(3) == 0 {
			x.remove(k)
			delete(model, k)
		} else {
			x.insert(k)
			model[k] = true
		}
		keys := make([]string, 0, len(model))
		for k := range model {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		probe := key()
		if rng.IntN(4) == 0 {
			probe = probe[:2]
		}
		name := func(n *indexNode) string {
			if n == nil {
				return ""
			}
			return n.key
		}
		var atLeast, after, lessThan, atMost string
		for _, k := range keys {
			if atLeast == "" && k >= probe {
				atLeast = k
			}
			if after == "" && k > probe {
				after = k
			}
			if k < probe {
				lessThan = k
			}
			if k <= probe {
				atMost = k
			}
		}
		if name(x.atLeast(probe)) != atLeast || name(x.after(probe)) != after || name(x.lessThan(probe)) != lessThan || name(x.atMost(probe)) != atMost {
			t.Fatalf("step %d probe %q: index disagrees with %v", step, probe, keys)
		}
		var walked []string
		for n := x.head.next[0]; n != nil; n = n.next[0] {
			walked = append(walked, n.key)
		}
		if !slices.Equal(walked, keys) || strings.Join(walked, "") != strings.Join(keys, "") {
			t.Fatalf("step %d: index order %v, want %v", step, walked, keys)
		}
	}
}

// The first spill writes the whole dirty set in key order and keeps only the
// most recently used maxSpilledEntries; every value stays readable.
func TestFirstSpillWritesOnceAndTrimsTheCache(t *testing.T) {
	const n = 3 * maxSpilledEntries
	s, err := Open(t.TempDir(), int64(n)*300, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Do(func(tx *Tx) error {
		for i := range n {
			if err := tx.Put(fmt.Sprintf("k/%05d", i), []byte("v")); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if h := s.Health(); s.spilled || h.DiskWrites != 0 || len(s.cache) != n {
		t.Fatalf("spilled within the budget: %+v", h)
	}
	if err = s.Do(func(tx *Tx) error { return tx.Put("k/big", make([]byte, int(s.health.LimitBytes)/2)) }); err != nil {
		t.Fatal(err)
	}
	h := s.Health()
	if !s.spilled || h.DiskWrites != n || len(s.dirty) != 1 || len(s.cache) > maxSpilledEntries {
		t.Fatalf("first spill: %d cached, %d dirty, %+v", len(s.cache), len(s.dirty), h)
	}
	if s.cache["k/big"] == nil || s.cache[fmt.Sprintf("k/%05d", n-1)] == nil || s.cache["k/00000"] != nil {
		t.Fatal("the trim did not keep the most recently used entries")
	}
	checkDirtyIndex(t, s)
	if err = s.Do(func(tx *Tx) error {
		count, err := tx.Count("k/")
		if err == nil && count != n+1 {
			err = fmt.Errorf("Count = %d, want %d", count, n+1)
		}
		if value, found, err := tx.Get("k/00000"); err != nil || !found || string(value) != "v" {
			return fmt.Errorf("trimmed entry lost: %q %v %v", value, found, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Memory mode keeps no dirty-key log: the key index orders the dirty set when
// the store spills. The log re-sorted the whole dirty set every 16,384 new
// keys, which made filling a large budget quadratic (V1622-2).
func TestMemoryModeKeepsNoDirtyKeyLog(t *testing.T) {
	const n = 40_000
	s, err := Open(t.TempDir(), 1<<30, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Do(func(tx *Tx) error {
		for i := range n {
			if err := tx.Put(fmt.Sprintf("k/%08x", uint32(i)*2654435761), []byte("v")); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(s.dirtyKeys)+len(s.dirtyLog) != 0 || len(s.dirty) != n {
		t.Fatalf("memory mode logged %d dirty keys", len(s.dirtyKeys)+len(s.dirtyLog))
	}
	if err = s.Do(func(tx *Tx) error { return s.spill() }); err != nil {
		t.Fatal(err)
	}
	if h := s.Health(); h.DiskWrites != n || len(s.dirty) != 0 || len(s.cache) != maxSpilledEntries {
		t.Fatalf("spill wrote %d of %d rows, %d still dirty", h.DiskWrites, n, len(s.dirty))
	}
	checkDirtyIndex(t, s)
}

// Once spilled, a prefix delete and Find use the key index; scanning the
// cache on every call cost 31% of CPU on ooo30k (V1622-2).
func TestSpilledDeleteAndFindDoNotScanTheCache(t *testing.T) {
	perCall := func(cached int, op func(*Tx) error) time.Duration {
		s, err := Open(t.TempDir(), 64<<20, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		best := time.Hour
		if err = s.Do(func(tx *Tx) error {
			for i := range cached {
				if err := tx.Put(fmt.Sprintf("cached/%05d", i), []byte("v")); err != nil {
					return err
				}
			}
			if err := s.spill(); err != nil {
				return err
			}
			for range 5 {
				start := time.Now()
				for range 500 {
					if err := op(tx); err != nil {
						return err
					}
				}
				best = min(best, time.Since(start)/500)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return best
	}
	for name, op := range map[string]func(*Tx) error{
		"Delete": func(tx *Tx) error { return tx.Delete("absent/") },
		"Find":   func(tx *Tx) error { _, _, _, err := tx.Find("absent/", "", false); return err },
	} {
		// Scanning 4096 entries costs ~10x one SQL statement; the index lookup
		// does not grow. Retry so one noisy sample cannot fail the build.
		var small, large time.Duration
		for range 3 {
			small, large = max(perCall(16, op), time.Nanosecond), perCall(maxSpilledEntries, op)
			if large < 3*small {
				break
			}
		}
		if large >= 3*small {
			t.Fatalf("%s cost grows with the cache: %v with 16 entries, %v with %d", name, small, large, maxSpilledEntries)
		}
	}
}
