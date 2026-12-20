package netio

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/delimited"
	"github.com/dreadl0ck/netcap/types"
)

func readCommittedDNS(t *testing.T, path string) (*AuditCommit, []string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	input, commit, err := CommittedAuditInput(f)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(input)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	r := delimited.NewReader(gz)
	var header types.Header
	if err := r.NextProto(&header); err != nil {
		t.Fatal(err)
	}
	var names []string
	for {
		var dns types.DNS
		err := r.NextProto(&dns)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("committed data has an unfinished frame or gzip member: %v", err)
		}
		names = append(names, dns.SrcIP)
	}
	return commit, names
}

func TestAuditFlushPublishesCompleteMembers(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		t.Run(map[bool]string{false: "unbuffered", true: "buffered"}[buffered], func(t *testing.T) {
			out := t.TempDir()
			w := newProtoWriter(&WriterConfig{Name: "DNS", Type: types.Type_NC_DNS, Out: out, Compress: true, Buffer: buffered, CompressionBlockSize: 1 << 20})
			if err := w.WriteHeader(types.Type_NC_DNS); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(out, "DNS.ncap.gz")
			if err := w.Write(&types.DNS{SrcIP: "192.0.2.1"}); err != nil {
				t.Fatal(err)
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			first, names := readCommittedDNS(t, path)
			if first == nil || first.Records != 1 || first.Closed || len(names) != 1 || names[0] != "192.0.2.1" {
				t.Fatal(first, names)
			}
			if err := w.Write(&types.DNS{SrcIP: "192.0.2.2"}); err != nil {
				t.Fatal(err)
			}
			_, names = readCommittedDNS(t, path)
			if len(names) != 1 {
				t.Fatal("an uncommitted record leaked to readers", names)
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			second, names := readCommittedDNS(t, path)
			if second.Generation != first.Generation || second.Bytes <= first.Bytes || second.Records != 2 || len(names) != 2 || names[1] != "192.0.2.2" {
				t.Fatal(second, names)
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			idle, _ := readCommittedDNS(t, path)
			if idle.Bytes != second.Bytes {
				t.Fatal("an idle flush grew the file")
			}
			w.Close(2)
			closed, names := readCommittedDNS(t, path)
			if !closed.Closed || closed.Records != 2 || len(names) != 2 {
				t.Fatal(closed, names)
			}
		})
	}
}

func TestAuditCommitRejectsInvalidBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "DNS.ncap.gz")
	if err := os.WriteFile(path, []byte("unfinished"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, data := range []string{`{`, `{"version":1,"generation":"run","bytes":100,"records":1}`, `{"version":1,"generation":"run","bytes":1,"records":-1}`} {
		if err := os.WriteFile(path+auditCommitSuffix, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadAuditCommit(f); err == nil {
			t.Fatalf("accepted invalid checkpoint: %s", data)
		}
	}
}
