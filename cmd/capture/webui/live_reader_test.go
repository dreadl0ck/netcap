package webui

import (
	"io"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

func useLiveCommits(t *testing.T) {
	previous := netio.CommitInterval()
	t.Cleanup(func() { netio.SetCommitInterval(previous) })
	netio.SetCommitInterval(0)
}

func TestLiveAuditReaderPinsCommittedPrefix(t *testing.T) {
	useLiveCommits(t)
	out := t.TempDir()
	w := netio.NewAuditRecordWriter(&netio.WriterConfig{Name: "DNS", Type: types.Type_NC_DNS, Out: out, Compress: true, Buffer: true, CompressionBlockSize: 1 << 20})
	if err := w.WriteHeader(types.Type_NC_DNS); err != nil {
		t.Fatal(err)
	}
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
	path := filepath.Join(out, "DNS.ncap.gz")
	first, err := NewAuditRecordReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	write("192.0.2.2")
	if _, err := first.ReadHeader(); err != nil {
		t.Fatal(err)
	}
	if dns, err := first.NextAs[*types.DNS](); err != nil || dns.SrcIP != "192.0.2.1" {
		t.Fatal(dns, err)
	}
	if _, err := first.NextRecord(); err != io.EOF {
		t.Fatal("an in-flight reader must not consume later commits", err)
	}
	second, err := NewAuditRecordReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err := second.ReadHeader(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"192.0.2.1", "192.0.2.2"} {
		if dns, err := second.NextAs[*types.DNS](); err != nil || dns.SrcIP != want {
			t.Fatal(dns, err)
		}
	}
	if _, err := second.NextRecord(); err != io.EOF {
		t.Fatal(err)
	}
	w.Close(2)
}
