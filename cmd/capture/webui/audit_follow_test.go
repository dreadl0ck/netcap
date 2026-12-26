package webui

import (
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

func followDNSWriter(t *testing.T) (netio.AuditRecordWriter, string) {
	t.Helper()
	useLiveCommits(t)
	out := t.TempDir()
	w := netio.NewAuditRecordWriter(&netio.WriterConfig{Name: "DNS", Type: types.Type_NC_DNS, Out: out, Compress: true, Buffer: true, CompressionBlockSize: 1 << 20})
	if err := w.WriteHeader(types.Type_NC_DNS); err != nil {
		t.Fatal(err)
	}
	return w, filepath.Join(out, "DNS.ncap.gz")
}

func writeFollowDNS(t *testing.T, w netio.AuditRecordWriter, ips ...string) {
	t.Helper()
	for _, ip := range ips {
		if err := w.Write(&types.DNS{SrcIP: ip}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
}

func TestAuditTailResumesInsideAndBetweenMembers(t *testing.T) {
	w, path := followDNSWriter(t)
	writeFollowDNS(t, w, "192.0.2.1", "192.0.2.2")
	tail, err := openAuditTail(path, "", "DNS", false)
	if err != nil {
		t.Fatal(err)
	}
	record, cursor, err := tail.Next()
	if err != nil || record.(*types.DNS).SrcIP != "192.0.2.1" {
		t.Fatal(record, err)
	}
	_ = tail.Close()
	resumed, err := openAuditTail(path, cursor, "DNS", false)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	record, _, err = resumed.Next()
	if err != nil || record.(*types.DNS).SrcIP != "192.0.2.2" {
		t.Fatal(record, err)
	}
	if _, _, err := resumed.Next(); !errors.Is(err, errAuditNotReady) {
		t.Fatal(err)
	}
	writeFollowDNS(t, w, "192.0.2.3")
	record, _, err = resumed.Next()
	if err != nil || record.(*types.DNS).SrcIP != "192.0.2.3" {
		t.Fatal(record, err)
	}
	w.Close(3)
	if _, _, err := resumed.Next(); !errors.Is(err, errAuditNotReady) || !resumed.closed {
		t.Fatal(err, resumed.closed)
	}
}

func TestAuditTailFromNowAndGenerationChecks(t *testing.T) {
	w, path := followDNSWriter(t)
	writeFollowDNS(t, w, "192.0.2.1")
	tail, err := openAuditTail(path, "", "DNS", true)
	if err != nil {
		t.Fatal(err)
	}
	defer tail.Close()
	if _, _, err := tail.Next(); !errors.Is(err, errAuditNotReady) {
		t.Fatal(err)
	}
	writeFollowDNS(t, w, "192.0.2.2")
	record, cursor, err := tail.Next()
	if err != nil || record.(*types.DNS).SrcIP != "192.0.2.2" {
		t.Fatal(record, err)
	}
	for _, bad := range []string{"other:0:0", strings.Split(cursor, ":")[0] + ":-1:0", strings.Split(cursor, ":")[0] + ":9999999999:0"} {
		if _, err := openAuditTail(path, bad, "DNS", false); !errors.Is(err, errAuditCursor) {
			t.Fatal(bad, err)
		}
	}
	if _, err := openAuditTail(path, "", "TCP", true); err == nil {
		t.Fatal("follow accepted a mislabeled file")
	}
	w.Close(2)
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tail.Next(); !errors.Is(err, errAuditCursor) {
		t.Fatal("replaced file retained its cursor", err)
	}
}

func TestAuditFollowReplaysCommittedRecordsAndCompletes(t *testing.T) {
	w, path := followDNSWriter(t)
	writeFollowDNS(t, w, "192.0.2.1", "192.0.2.2")
	tail, err := openAuditTail(path, "", "DNS", false)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := tail.Next()
	if err != nil {
		t.Fatal(err)
	}
	_ = tail.Close()
	w.Close(2)
	r := httptest.NewRequest("GET", "/api/audit/DNS/follow", nil)
	r.Header.Set("Last-Event-ID", cursor)
	response := httptest.NewRecorder()
	HandleAuditRecords(filepath.Dir(path))(response, r)
	body := response.Body.String()
	if response.Code != 200 || strings.Count(body, "event: record") != 1 || !strings.Contains(body, "192.0.2.2") || strings.Contains(body, "192.0.2.1") || !strings.Contains(body, "event: complete") {
		t.Fatal(response.Code, body)
	}
	bad := httptest.NewRecorder()
	r.Header.Set("Last-Event-ID", "other:0:0")
	HandleAuditFollow(bad, r, path, "DNS")
	if !strings.Contains(bad.Body.String(), "event: gap") {
		t.Fatal(bad.Body)
	}
}

func TestAuditFollowValidatesAndAppliesFilters(t *testing.T) {
	w, path := followDNSWriter(t)
	writeFollowDNS(t, w, "192.0.2.1", "192.0.2.2")
	w.Close(2)
	r := httptest.NewRequest("GET", "/api/audit/DNS/follow", nil)
	q := r.URL.Query()
	q.Set("filter", `SrcIP == "192.0.2.2"`)
	r.URL.RawQuery = q.Encode()
	response := httptest.NewRecorder()
	HandleAuditFollow(response, r, path, "DNS")
	if response.Code != 200 || strings.Count(response.Body.String(), "event: record") != 1 || !strings.Contains(response.Body.String(), "192.0.2.2") || strings.Contains(response.Body.String(), "192.0.2.1") {
		t.Fatal(response.Code, response.Body)
	}
	q.Set("filter", "(")
	r.URL.RawQuery = q.Encode()
	bad := httptest.NewRecorder()
	HandleAuditFollow(bad, r, path, "DNS")
	if bad.Code != 400 || strings.Contains(bad.Body.String(), "event: record") {
		t.Fatal(bad.Code, bad.Body)
	}
}

func TestCompactConnectionResume(t *testing.T) {
	useLiveCommits(t)
	dir := t.TempDir()
	w := netio.NewAuditRecordWriter(&netio.WriterConfig{Name: "Connection", Type: types.Type_NC_Connection, Out: dir, Compress: true, Buffer: true, CompressionBlockSize: 1 << 20})
	if err := w.WriteHeader(types.Type_NC_Connection); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := w.Write(&types.Connection{SnapshotSequence: uint64(i + 1), CommunityID: []string{"a", "b", "a"}[i]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	w.Close(3)
	path := filepath.Join(dir, "Connection.ncap.gz")
	request := func(cursor string) string {
		r := httptest.NewRequest("GET", "/api/audit/Connection/follow?communityId=a", nil)
		r.Header.Set("X-Netcap-Follow", "connection-proto-v1")
		r.Header.Set("Last-Event-ID", cursor)
		out := httptest.NewRecorder()
		HandleAuditFollow(out, r, path, "Connection")
		if out.Header().Get("X-Netcap-Follow") != "connection-proto-v1" || !strings.Contains(out.Body.String(), "event: complete") {
			t.Fatal(out.Body)
		}
		return out.Body.String()
	}
	body := request("")
	if strings.Count(body, "event: connection-proto-v1") != 2 {
		t.Fatal(body)
	}
	_, rest, _ := strings.Cut(body, "\nid: ")
	cursor, _, _ := strings.Cut(rest, "\n")
	resumed := request(cursor)
	_, data, _ := strings.Cut(resumed, "event: connection-proto-v1\ndata: ")
	line, _, _ := strings.Cut(data, "\n")
	raw, err := base64.StdEncoding.DecodeString(line)
	var c types.Connection
	if err != nil || c.Unmarshal(raw) != nil || c.SnapshotSequence != 3 || strings.Count(resumed, "event: connection-proto-v1") != 1 {
		t.Fatal(resumed)
	}
}

func TestCompactConnectionBacklog(t *testing.T) {
	useLiveCommits(t)
	dir := t.TempDir()
	w := netio.NewAuditRecordWriter(&netio.WriterConfig{Name: "Connection", Type: types.Type_NC_Connection, Out: dir, Compress: true, Buffer: true, CompressionBlockSize: 1 << 20})
	if err := w.WriteHeader(types.Type_NC_Connection); err != nil {
		t.Fatal(err)
	}
	for i := range 300 {
		if err := w.Write(&types.Connection{SnapshotSequence: uint64(i + 1), NetworkScope: strings.Repeat("x", 512)}); err != nil {
			t.Fatal(err)
		}
		if i == 149 || i == 299 {
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	w.Close(300)
	r := httptest.NewRequest("GET", "/api/audit/Connection/follow", nil)
	r.Header.Set("X-Netcap-Follow", "connection-proto-v1")
	out := httptest.NewRecorder()
	HandleAuditFollow(out, r, filepath.Join(dir, "Connection.ncap.gz"), "Connection")
	count := 0
	for _, frame := range strings.Split(out.Body.String(), "\n\n") {
		_, line, found := strings.Cut(frame, "event: connection-proto-v1\ndata: ")
		if !found {
			continue
		}
		count++
		raw, err := base64.StdEncoding.DecodeString(line)
		var c types.Connection
		if err != nil || c.Unmarshal(raw) != nil || c.SnapshotSequence != uint64(count) {
			t.Fatalf("out of order at %d", count)
		}
	}
	if count != 300 || !strings.Contains(out.Body.String(), "event: complete") {
		t.Fatalf("incomplete backlog: %d", count)
	}
}
