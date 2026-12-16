package aggregate

import (
	"fmt"
	"testing"
)

func TestSpillFilterKeepsBulkAndReinsertedRows(t *testing.T) {
	s, err := Open(t.TempDir(), 8<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Do(func(tx *Tx) error {
		if err := s.spill(); err != nil {
			return err
		}
		rows := make([]Row, BatchRows+7)
		for i := range rows {
			rows[i] = Row{Key: fmt.Sprintf("row/%d", i), Value: []byte{byte(i)}}
		}
		if err := tx.PutRows(rows); err != nil {
			return err
		}
		for _, row := range rows {
			got, found, err := tx.Get(row.Key)
			if err != nil || !found || string(got) != string(row.Value) {
				return fmt.Errorf("missing bulk row %q: %v", row.Key, err)
			}
		}
		if err := tx.DeleteKey("row/0"); err != nil {
			return err
		}
		if _, found, err := tx.Get("row/0"); found || err != nil {
			return fmt.Errorf("stale row after delete: %v", err)
		}
		if err := tx.Put("row/0", []byte("new")); err != nil {
			return err
		}
		if err := tx.flushPrefix("row/"); err != nil {
			return err
		}
		s.uncache(s.cache["row/0"])
		got, found, err := tx.Get("row/0")
		if !found || string(got) != "new" || err != nil {
			return fmt.Errorf("reinserted row missing: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
