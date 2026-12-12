package webui

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/delimited"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

type auditPage struct {
	urls     []string
	complete map[string]any
	errors   []string
}

func requestAuditPage(t *testing.T, file, query string) auditPage {
	t.Helper()
	w := httptest.NewRecorder()
	HandleAuditStream(w, httptest.NewRequest("GET", "/?"+query, nil), file, "HTTP")
	var page auditPage
	for _, event := range strings.Split(w.Body.String(), "\n\n") {
		name, data, ok := strings.Cut(event, "\ndata: ")
		switch strings.TrimPrefix(name, "event: ") {
		case "record":
			var record struct{ URL string }
			if err := json.Unmarshal([]byte(data), &record); !ok || err != nil {
				t.Fatalf("bad record event %q: %v", event, err)
			}
			page.urls = append(page.urls, record.URL)
		case "complete":
			if err := json.Unmarshal([]byte(data), &page.complete); err != nil {
				t.Fatalf("bad completion %q: %v", data, err)
			}
		case "error":
			page.errors = append(page.errors, data)
		}
	}
	return page
}

// walkAuditPages follows nextOffset until the stream reports no more records.
func walkAuditPages(t *testing.T, file, query string, limit int) []string {
	t.Helper()
	var all []string
	for offset := 0; ; {
		page := requestAuditPage(t, file, fmt.Sprintf("%s&limit=%d&offset=%d", query, limit, offset))
		if len(page.errors) != 0 || page.complete == nil {
			t.Fatalf("page at %d failed: %v", offset, page.errors)
		}
		all = append(all, page.urls...)
		next := int(page.complete["nextOffset"].(float64))
		if page.complete["hasMore"] != true {
			return all
		}
		if next <= offset {
			t.Fatalf("no progress at offset %d", offset)
		}
		offset = next
	}
}

// fortyRequests returns requests that share five timestamps, so ordering has
// to break ties by content.
func fortyRequests() []*types.HTTP {
	records := make([]*types.HTTP, 40)
	for i := range records {
		records[i] = &types.HTTP{Timestamp: 1_000 + int64(i%5), Method: "GET", URL: fmt.Sprintf("/u%02d", i), SrcIP: "10.0.0.1", DstIP: "10.0.0.2"}
	}
	return records
}

func writeShuffledHTTP(t *testing.T, records []*types.HTTP, seed uint64) string {
	t.Helper()
	shuffled := slices.Clone(records)
	rand.New(rand.NewPCG(seed, 1)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	rows := make([]proto.Message, len(shuffled))
	for i, r := range shuffled {
		rows[i] = r
	}
	return writeTimelineAuditFile(t, t.TempDir(), "HTTP", types.Type_NC_HTTP, rows)
}

func TestAuditStreamOrderIsIndependentOfStorageOrder(t *testing.T) {
	records := fortyRequests()
	first, second := writeShuffledHTTP(t, records, 1), writeShuffledHTTP(t, records, 2)

	storage1 := walkAuditPages(t, first, "full=true", 500)
	storage2 := walkAuditPages(t, second, "full=true", 500)
	if slices.Equal(storage1, storage2) {
		t.Fatal("fixture: the two files have the same storage order")
	}
	for _, query := range []string{"full=true&sort=storage"} {
		if got := walkAuditPages(t, first, query, 500); !slices.Equal(got, storage1) {
			t.Fatalf("%s changed storage order", query)
		}
	}

	asc1 := walkAuditPages(t, first, "full=true&sort=asc", 500)
	asc2 := walkAuditPages(t, second, "full=true&sort=asc", 500)
	if len(asc1) != 40 || !slices.Equal(asc1, asc2) {
		t.Fatalf("order depends on storage order:\n%v\n%v", asc1, asc2)
	}
	times := map[string]int64{}
	for _, r := range records {
		times[r.URL] = r.Timestamp
	}
	if !slices.IsSortedFunc(asc1, func(a, b string) int { return int(times[a] - times[b]) }) {
		t.Fatalf("not ordered by time: %v", asc1)
	}
	if slices.Equal(asc1, storage1) {
		t.Fatal("ascending order equals this file's storage order; the fixture proves nothing")
	}

	desc := walkAuditPages(t, first, "full=true&sort=desc", 500)
	slices.Reverse(desc)
	if !slices.Equal(desc, asc1) {
		t.Fatalf("descending is not the reverse of ascending:\n%v\n%v", desc, asc1)
	}

	// Pages concatenate to the whole result, whatever their size.
	for _, limit := range []int{1, 7, 39, 40} {
		if got := walkAuditPages(t, second, "full=true&sort=asc", limit); !slices.Equal(got, asc1) {
			t.Fatalf("limit %d: pages differ from the full result:\n%v\n%v", limit, got, asc1)
		}
	}
}

func TestAuditStreamOrderedPagesKeepCounters(t *testing.T) {
	file := writeShuffledHTTP(t, fortyRequests(), 3)
	page := requestAuditPage(t, file, "full=true&sort=asc&limit=7&offset=10")
	want := map[string]float64{"total": 40, "scanned": 40, "count": 7, "nextOffset": 17}
	for key, value := range want {
		if page.complete[key] != value {
			t.Fatalf("%s = %v, want %v: %v", key, page.complete[key], value, page.complete)
		}
	}
	if page.complete["hasMore"] != true || page.complete["order"] != "asc" || len(page.urls) != 7 {
		t.Fatalf("ordered page: %v %v", page.complete, page.urls)
	}
	if last := requestAuditPage(t, file, "full=true&sort=desc&limit=7&offset=35"); last.complete["hasMore"] != false || len(last.urls) != 5 || last.complete["order"] != "desc" {
		t.Fatalf("last page: %v %v", last.complete, last.urls)
	}
	if beyond := requestAuditPage(t, file, "full=true&sort=asc&limit=7&offset=400"); len(beyond.urls) != 0 || beyond.complete["total"] != 40.0 || beyond.complete["hasMore"] != false {
		t.Fatalf("offset past the end: %v %v", beyond.complete, beyond.urls)
	}
	counted := requestAuditPage(t, file, "full=true&sort=asc&countOnly=true")
	if len(counted.urls) != 0 || counted.complete["total"] != 40.0 || counted.complete["order"] != "asc" {
		t.Fatalf("count only: %v %v", counted.complete, counted.urls)
	}
	if plain := requestAuditPage(t, file, "limit=3"); plain.complete["order"] != "storage" || len(plain.urls) != 3 {
		t.Fatalf("the default stays storage order for existing callers: %v", plain.complete)
	}
}

func TestAuditStreamOrderedPagesApplyFieldProjection(t *testing.T) {
	file := writeShuffledHTTP(t, fortyRequests(), 6)
	w := httptest.NewRecorder()
	HandleAuditStream(w, httptest.NewRequest("GET", "/?full=true&sort=asc&limit=3&fields=URL,Timestamp", nil), file, "HTTP")
	var times []float64
	for _, event := range strings.Split(w.Body.String(), "\n\n") {
		data, ok := strings.CutPrefix(event, "event: record\ndata: ")
		if !ok {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(data), &record); err != nil {
			t.Fatal(err)
		}
		if len(record) != 2 || record["URL"] == nil || record["Timestamp"] == nil {
			t.Fatalf("projection kept %v", record)
		}
		times = append(times, record["Timestamp"].(float64))
	}
	if len(times) != 3 || !slices.IsSorted(times) {
		t.Fatalf("projected ordered page: %v", times)
	}
}

func TestAuditStreamOrderedPagesApplyFilters(t *testing.T) {
	records := fortyRequests()
	for i, r := range records {
		if i%2 == 1 {
			r.Method = "POST"
		}
	}
	file := writeShuffledHTTP(t, records, 4)
	got := walkAuditPages(t, file, "full=true&sort=asc&filter="+url.QueryEscape("Method == 'POST'"), 6)
	if len(got) != 20 {
		t.Fatalf("filtered result has %d records, want 20", len(got))
	}
	for _, u := range got {
		var n int
		fmt.Sscanf(u, "/u%d", &n)
		if n%2 != 1 {
			t.Fatalf("%s does not match the filter", u)
		}
	}
	if page := requestAuditPage(t, file, "full=true&sort=asc&limit=3&filter="+url.QueryEscape("Method == 'POST'")); page.complete["total"] != 20.0 || page.complete["scanned"] != 40.0 {
		t.Fatalf("filtered counters: %v", page.complete)
	}
}

// Go randomizes map iteration, so a digest of an unordered encoding would flip
// the order of two records with equal times from one request to the next.
func TestAuditStreamOrderTiesDoNotDependOnMapIteration(t *testing.T) {
	headers := func(seed string) map[string]string {
		out := map[string]string{}
		for i := range 24 {
			out[fmt.Sprintf("X-Header-%02d", i)] = fmt.Sprintf("%s-%d", seed, i)
		}
		return out
	}
	rows := []proto.Message{
		&types.HTTP{Timestamp: 5, Method: "GET", URL: "/a", RequestHeader: headers("a")},
		&types.HTTP{Timestamp: 5, Method: "GET", URL: "/b", RequestHeader: headers("b")},
		&types.HTTP{Timestamp: 5, Method: "GET", URL: "/c", RequestHeader: headers("c")},
	}
	file := writeTimelineAuditFile(t, t.TempDir(), "HTTP", types.Type_NC_HTTP, rows)
	want := walkAuditPages(t, file, "full=true&sort=asc", 500)
	for range 25 {
		if got := walkAuditPages(t, file, "full=true&sort=asc", 500); !slices.Equal(got, want) {
			t.Fatalf("equal-time order changed between requests: %v then %v", want, got)
		}
	}
}

func TestAuditStreamOrderedPagesStayWithinTheByteBudget(t *testing.T) {
	value := strings.Repeat("header", 10000)
	rows := make([]proto.Message, 5)
	for i := range rows {
		rows[i] = &types.HTTP{Timestamp: int64(50 - i), Method: "GET", URL: fmt.Sprintf("/big%d", i), RequestHeader: map[string]string{"X-Large": value}}
	}
	file := writeTimelineAuditFile(t, t.TempDir(), "HTTP", types.Type_NC_HTTP, rows)
	page := requestAuditPage(t, file, "full=true&sort=asc&limit=500")
	if len(page.urls) < 1 || len(page.urls) >= 5 || page.complete["hasMore"] != true {
		t.Fatalf("an 80 KiB page held %d large records: %v", len(page.urls), page.complete)
	}
	// Following nextOffset still visits every record, oldest first.
	got := walkAuditPages(t, file, "full=true&sort=asc", 500)
	if want := []string{"/big4", "/big3", "/big2", "/big1", "/big0"}; !slices.Equal(got, want) {
		t.Fatalf("paged walk: %v", got)
	}
}

func TestAuditStreamSortNeedsCompleteRecords(t *testing.T) {
	file := writeShuffledHTTP(t, fortyRequests(), 5)
	for _, query := range []string{"sort=asc", "sort=desc&limit=5", "full=true&sort=sideways"} {
		page := requestAuditPage(t, file, query)
		if len(page.errors) != 1 || page.complete != nil || len(page.urls) != 0 {
			t.Fatalf("%s: want exactly one error event, got %v %v", query, page.errors, page.complete)
		}
	}
	if page := requestAuditPage(t, file, "sort=storage&limit=2"); len(page.errors) != 0 || len(page.urls) != 2 {
		t.Fatalf("sort=storage without full records: %v", page.errors)
	}
}

func TestPartialQueryGenerationBindsTheOrder(t *testing.T) {
	base := func(sort ...string) string {
		q := url.Values{"full": {"true"}}
		if len(sort) != 0 {
			q["sort"] = sort
		}
		return partialQueryGeneration("run", "stage", "HTTP", q)
	}
	if base() == base("asc") || base("asc") == base("desc") || base("asc") != base("asc") {
		t.Fatal("a continuation could change the order between pages")
	}
}

func TestPartialAuditOrderedPagesBindTheirOrder(t *testing.T) {
	handler, run, generation, _ := partialAuditFixture(t, false)
	query := func(extra string) (int, string) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/audit/Connection/stream?sessionId=owned&allowPartial=true&full=true&limit=1"+extra, nil))
		return w.Code, w.Body.String()
	}
	completion := func(body string) (summary struct {
		Order           string
		QueryGeneration string
		HasMore         bool
	}) {
		t.Helper()
		_, data, _ := strings.Cut(body, "event: complete\ndata: ")
		if err := json.Unmarshal([]byte(data), &summary); err != nil {
			t.Fatalf("no completion in %s: %v", body, err)
		}
		return summary
	}
	// Walk both directions page by page, each continuation bound to its first page.
	seen := map[string][]string{}
	for _, order := range []string{"asc", "desc"} {
		code, body := query("&sort=" + order)
		first := completion(body)
		if code != 200 || first.Order != order || first.QueryGeneration == "" || !first.HasMore {
			t.Fatalf("%s first page: %d %s", order, code, body)
		}
		continuation := "&offset=1&runId=" + run + "&stageGeneration=" + generation + "&queryGeneration=" + first.QueryGeneration
		code, rest := query("&sort=" + order + continuation)
		if code != 200 || completion(rest).HasMore {
			t.Fatalf("%s continuation: %d %s", order, code, rest)
		}
		for _, page := range []string{body, rest} {
			for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
				if strings.Contains(page, ip) {
					seen[order] = append(seen[order], ip)
				}
			}
		}
		// The continuation may not switch the order, or drop it.
		other := map[string]string{"asc": "desc", "desc": "asc"}[order]
		if code, _ := query("&sort=" + other + continuation); code != 409 {
			t.Fatalf("a %s continuation of a %s query got %d, want 409", other, order, code)
		}
		if code, _ := query(continuation); code != 409 {
			t.Fatalf("an unordered continuation of a %s query got %d, want 409", order, code)
		}
	}
	if len(seen["asc"]) != 2 || len(seen["desc"]) != 2 || seen["asc"][0] != seen["desc"][1] || seen["asc"][1] != seen["desc"][0] {
		t.Fatalf("descending is not the reverse of ascending: %v", seen)
	}
}

func TestAuditWindowMatchesAFullSort(t *testing.T) {
	rng := rand.New(rand.NewPCG(26, 7))
	type row struct {
		time    int64
		digest  [sha256.Size]byte
		ordinal int
	}
	var rows []row
	for i := range 500 {
		// Few distinct times and a coarse digest force ties on both keys.
		rows = append(rows, row{time: int64(rng.IntN(12)), digest: sha256.Sum256([]byte{byte(rng.IntN(20))}), ordinal: i})
	}
	for _, order := range []string{auditOrderAsc, auditOrderDesc} {
		reference := newAuditWindow(len(rows), order)
		var expected []auditItem
		for _, r := range rows {
			expected = append(expected, auditItem{time: r.time, digest: r.digest, ordinal: r.ordinal})
		}
		sort.Slice(expected, func(i, j int) bool { return reference.compare(&expected[i], &expected[j]) < 0 })
		for _, n := range []int{1, 7, 64, 499, 500, 900} {
			w := newAuditWindow(n, order)
			digests := 0
			for _, i := range rng.Perm(len(rows)) {
				r := rows[i]
				if err := w.offer(r.time, r.ordinal, func() ([sha256.Size]byte, error) { digests++; return r.digest, nil }); err != nil {
					t.Fatal(err)
				}
			}
			got := w.sorted()
			if want := expected[:min(n, len(expected))]; len(got) != len(want) {
				t.Fatalf("%s n=%d: kept %d records, want %d", order, n, len(got), len(want))
			} else {
				for i := range got {
					if got[i].time != want[i].time || got[i].digest != want[i].digest || got[i].ordinal != want[i].ordinal {
						t.Fatalf("%s n=%d: position %d is %+v, want %+v", order, n, i, got[i], want[i])
					}
				}
			}
			if n == 7 && digests >= len(rows) {
				t.Fatalf("digests computed for all %d records; the time check should skip most", digests)
			}
		}
	}
}

func TestAuditWindowRefusesToExceedItsBudget(t *testing.T) {
	w := newAuditWindow(10, auditOrderAsc)
	w.budget = 3 * auditItemOverhead
	digest := func() ([sha256.Size]byte, error) { return [sha256.Size]byte{}, nil }
	for i := range 3 {
		if err := w.offer(int64(i), i, digest); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.offer(3, 3, digest); err != errAuditWindowFull {
		t.Fatalf("got %v, want %v", err, errAuditWindowFull)
	}
	// A full window replaces its last record without growing.
	w = newAuditWindow(3, auditOrderAsc)
	w.budget = 3 * auditItemOverhead
	for i := range 6 {
		if err := w.offer(int64(6-i), i, digest); err != nil {
			t.Fatal(err)
		}
	}
	if got := w.sorted(); len(got) != 3 || got[0].time != 1 || got[2].time != 3 {
		t.Fatalf("window kept %+v", got)
	}
}

// largeShuffledRequests writes n requests of about 2 KiB with distinct times in
// shuffled storage order.
func largeShuffledRequests(t *testing.T, n int) string {
	t.Helper()
	records := make([]*types.HTTP, n)
	pad := strings.Repeat("x", 2048)
	for i := range records {
		records[i] = &types.HTTP{Timestamp: int64(10_000 + i), Method: "GET", URL: fmt.Sprintf("/r%05d", i), RequestHeader: map[string]string{"X-Pad": pad}}
	}
	return writeShuffledHTTP(t, records, 11)
}

// The window holds keys, not frames, so a deep ordered page fails only where
// the keys exceed the budget (V1622-1: past ~150,000 Connection records every
// asc/desc page failed while sort=storage worked).
func TestAuditStreamDeepOrderedPagesHoldKeysOnly(t *testing.T) {
	const n = 3000
	file := largeShuffledRequests(t, n)
	old := auditWindowBudget
	t.Cleanup(func() { auditWindowBudget = old })
	// Room for every key, while the frames alone are about 2,000 times larger.
	auditWindowBudget = n * auditItemOverhead
	for _, order := range []string{"asc", "desc"} {
		page := requestAuditPage(t, file, "full=true&fields=URL&sort="+order+"&limit=50&offset=2950")
		if len(page.errors) != 0 || len(page.urls) != 50 || page.complete["hasMore"] != false {
			t.Fatalf("%s deep page: %v %d records %v", order, page.errors, len(page.urls), page.complete)
		}
		for i, got := range page.urls {
			want := fmt.Sprintf("/r%05d", 2950+i)
			if order == "desc" {
				want = fmt.Sprintf("/r%05d", n-1-2950-i)
			}
			if got != want {
				t.Fatalf("%s position %d: %s, want %s", order, 2950+i, got, want)
			}
		}
	}
	auditWindowBudget = 100 * auditItemOverhead
	if page := requestAuditPage(t, file, "full=true&sort=asc&limit=50&offset=200"); len(page.errors) != 1 || !strings.Contains(page.errors[0], "memory budget") || len(page.urls) != 0 {
		t.Fatalf("a window over its key budget: %v %d records", page.errors, len(page.urls))
	}
}

// The second pass reads only the page's records and refuses a file whose
// records no longer match the keys of the first pass.
func TestAuditPageRecordsRejectAChangedFile(t *testing.T) {
	rows := func(prefix string) []proto.Message {
		out := make([]proto.Message, 20)
		for i := range out {
			out[i] = &types.HTTP{Timestamp: int64(i), Method: "GET", URL: fmt.Sprintf("/%s%02d", prefix, i)}
		}
		return out
	}
	dir := t.TempDir()
	original := writeTimelineAuditFile(t, filepath.Join(dir), "HTTP", types.Type_NC_HTTP, rows("a"))
	keys := func(path string) []auditItem {
		r, err := NewAuditRecordReader(path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err = r.ReadHeader(); err != nil {
			t.Fatal(err)
		}
		w := newAuditWindow(20, auditOrderDesc)
		for ordinal := 1; ; ordinal++ {
			record, err := r.NextRecord()
			if err != nil {
				break
			}
			if err = w.offerRecord(record, ordinal); err != nil {
				t.Fatal(err)
			}
		}
		return w.sorted()[5:8]
	}
	page := keys(original)
	read := func(path string, page []auditItem) ([]proto.Message, error) {
		r, err := NewAuditRecordReader(path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err = r.ReadHeader(); err != nil {
			t.Fatal(err)
		}
		return auditPageRecords(t.Context(), r, page, nil)
	}
	records, err := read(original, page)
	if err != nil || len(records) != 3 {
		t.Fatal(records, err)
	}
	for i, record := range records {
		if got, want := record.(*types.HTTP).URL, fmt.Sprintf("/a%02d", 14-i); got != want {
			t.Fatalf("record %d is %s, want %s", i, got, want)
		}
	}
	changed := writeTimelineAuditFile(t, filepath.Join(dir, ".."), "HTTP", types.Type_NC_HTTP, rows("b"))
	if _, err = read(changed, page); err != errAuditChanged {
		t.Fatalf("changed file: %v", err)
	}
	shorter := writeTimelineAuditFile(t, t.TempDir(), "HTTP", types.Type_NC_HTTP, rows("a")[:10])
	if _, err = read(shorter, page); err != errAuditChanged {
		t.Fatalf("truncated file: %v", err)
	}
}

// BenchmarkAuditStreamPage measures one 500-record page of a 100,000-record
// file. Every page rescans the file, so ordering adds to a cost already paid.
func BenchmarkAuditStreamPage(b *testing.B) {
	rows := make([]proto.Message, 100_000)
	for i := range rows {
		rows[i] = &types.HTTP{Timestamp: int64(100_000 - i), Method: "GET", URL: fmt.Sprintf("/path/%06d", i), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", RequestHeader: map[string]string{"Host": "example.test", "User-Agent": "bench"}}
	}
	file := filepath.Join(b.TempDir(), "HTTP"+defaults.FileExtension+".gz")
	f, err := os.Create(file)
	if err != nil {
		b.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	out := delimited.NewWriter(gz)
	if err := out.PutProto(&types.Header{Type: types.Type_NC_HTTP, Created: 1, Version: "bench"}); err != nil {
		b.Fatal(err)
	}
	for _, row := range rows {
		if err := out.PutProto(row); err != nil {
			b.Fatal(err)
		}
	}
	if err := errors.Join(gz.Close(), f.Close()); err != nil {
		b.Fatal(err)
	}
	for _, order := range []string{"storage", "asc", "desc"} {
		for _, offset := range []int{0, 90_000} {
			b.Run(fmt.Sprintf("%s/offset=%d", order, offset), func(b *testing.B) {
				for b.Loop() {
					w := httptest.NewRecorder()
					HandleAuditStream(w, httptest.NewRequest("GET", fmt.Sprintf("/?full=true&limit=500&offset=%d&sort=%s", offset, order), nil), file, "HTTP")
					if !strings.Contains(w.Body.String(), "event: complete") {
						b.Fatal(w.Body.String()[:200])
					}
				}
			})
		}
	}
}
