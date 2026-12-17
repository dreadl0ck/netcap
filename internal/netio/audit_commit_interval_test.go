/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package netio

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

func TestDurableDue(t *testing.T) {
	defer SetCommitInterval(CommitInterval())
	now := time.Now()
	SetCommitInterval(0)
	if !durableDue(now, now) {
		t.Fatal("zero interval must publish every flush")
	}
	SetCommitInterval(-time.Second)
	if CommitInterval() != 0 {
		t.Fatal("negative interval must clamp to zero")
	}
	SetCommitInterval(time.Second)
	if !durableDue(time.Time{}, now) {
		t.Fatal("first flush must publish")
	}
	if durableDue(now.Add(-500*time.Millisecond), now) {
		t.Fatal("published again inside the interval")
	}
	if !durableDue(now.Add(-time.Second), now) {
		t.Fatal("did not publish after the interval")
	}
}

// Offline captures bound intermediate publishes; Close still publishes the full closed prefix.
func TestAuditFlushCommitInterval(t *testing.T) {
	defer SetCommitInterval(CommitInterval())
	SetCommitInterval(time.Hour)
	out := t.TempDir()
	w := newProtoWriter(&WriterConfig{Name: "DNS", Type: types.Type_NC_DNS, Out: out, Compress: true, Buffer: true, CompressionBlockSize: 1 << 20})
	if err := w.WriteHeader(types.Type_NC_DNS); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(out, "DNS.ncap.gz")
	write := func(ip string) {
		t.Helper()
		if err := w.Write(&types.DNS{SrcIP: ip}); err != nil {
			t.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	write("192.0.2.1")
	first, names := readCommittedDNS(t, path)
	if first == nil || first.Records != 1 || first.Closed || len(names) != 1 {
		t.Fatal("first flush must publish", first, names)
	}
	write("192.0.2.2")
	second, names := readCommittedDNS(t, path)
	if second.Records != 1 || len(names) != 1 {
		t.Fatal("flush inside the interval published", second, names)
	}
	w.lastDurable = time.Now().Add(-2 * time.Hour)
	write("192.0.2.3")
	third, names := readCommittedDNS(t, path)
	if third.Generation != first.Generation || third.Records != 3 || len(names) != 3 || names[2] != "192.0.2.3" {
		t.Fatal("flush after the interval did not publish the whole prefix", third, names)
	}
	write("192.0.2.4")
	if !w.dirty {
		t.Fatal("a skipped flush must leave the writer dirty")
	}
	w.lastDurable = time.Now().Add(-2 * time.Hour)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	fourth, names := readCommittedDNS(t, path)
	if fourth.Records != 4 || len(names) != 4 {
		t.Fatal("a due flush without new writes must publish skipped records", fourth, names)
	}
	write("192.0.2.5")
	if _, size := w.Close(5); size == 0 {
		t.Fatal("close discarded the audit")
	}
	if err := w.Error(); err != nil {
		t.Fatal(err)
	}
	final, names := readCommittedDNS(t, path)
	if !final.Closed || final.Records != 5 || len(names) != 5 || names[4] != "192.0.2.5" {
		t.Fatal("close must publish every record", final, names)
	}
}
