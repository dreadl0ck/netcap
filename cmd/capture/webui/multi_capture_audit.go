package webui

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// maxMultiAuditWindow bounds offset+limit of a multi-capture record page:
// every source is scanned for its first offset+limit matches.
const maxMultiAuditWindow = 10_000

// auditRecordsMerge serves /api/audit/{type}/{action} across captures.
func auditRecordsMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/audit/"), "/")
	action := "stream"
	if len(parts) > 1 {
		action = parts[1]
	}
	switch action {
	case "fields":
		// Field metadata depends on the record type only.
		runSource(r, sources[0], single, sourceQuery(r)).relay(w)
	case "meta":
		auditMetaMerge(w, r, sources, single)
	case "values":
		auditValuesMerge(w, r, sources, single)
	case "stream":
		if r.URL.Query().Has("evidence") {
			singleOnly(w)
			return
		}
		auditStreamMerge(w, r, sources, single)
	default:
		singleOnly(w)
	}
}

// eachAuditSource runs single per source and skips sources that lack the
// record type (404). It returns false after relaying an error.
func eachAuditSource(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc, q url.Values, visit func(captureSource, jsonObject) error) bool {
	var missing *bufferedResponse
	found := false
	for _, src := range sources {
		rec := runSource(r, src, single, q)
		if rec.status == http.StatusNotFound {
			missing = rec
			continue
		}
		if !rec.ok() {
			rec.relay(w)
			return false
		}
		var obj jsonObject
		if err := decodeJSONNumbers(rec.body.Bytes(), &obj); err != nil {
			respondMergeError(w, r, err)
			return false
		}
		if err := visit(src, obj); err != nil {
			respondMergeError(w, r, err)
			return false
		}
		found = true
	}
	if !found && missing != nil {
		missing.relay(w)
		return false
	}
	return true
}

func auditMetaMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	var out jsonObject
	refs := []captureRef{}
	ok := eachAuditSource(w, r, sources, single, sourceQuery(r), func(src captureSource, obj jsonObject) error {
		refs = append(refs, src.ref())
		if out == nil {
			out = obj
			return nil
		}
		out["recordCount"] = addNumbers(out["recordCount"], obj["recordCount"])
		complete, _ := out["recordCountComplete"].(bool)
		other, _ := obj["recordCountComplete"].(bool)
		out["recordCountComplete"] = complete && other
		return nil
	})
	if !ok {
		return
	}
	delete(out, "filePath")
	out["captures"] = refs
	RespondJSON(w, http.StatusOK, out)
}

func auditValuesMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	var out jsonObject
	ok := eachAuditSource(w, r, sources, single, sourceQuery(r), func(_ captureSource, obj jsonObject) error {
		if out == nil {
			out = obj
			return nil
		}
		values, _ := out["fieldValues"].(jsonObject)
		if values == nil {
			values = jsonObject{}
			out["fieldValues"] = values
		}
		other, _ := obj["fieldValues"].(jsonObject)
		for field, list := range other {
			have, _ := values[field].([]any)
			add, _ := list.([]any)
			values[field] = unionValues(have, add)
		}
		out["recordScanned"] = addNumbers(out["recordScanned"], obj["recordScanned"])
		return nil
	})
	if !ok {
		return
	}
	limit := intField(out, "maxPerField")
	if values, _ := out["fieldValues"].(jsonObject); values != nil && limit > 0 {
		for field, list := range values {
			items, _ := list.([]any)
			slices.SortFunc(items, func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
			values[field] = items[:min(len(items), limit)]
		}
	}
	RespondJSON(w, http.StatusOK, out)
}

type sourceSSEEvent struct {
	name string
	data []byte
}

func parseSSE(body []byte) []sourceSSEEvent {
	var events []sourceSSEEvent
	var current sourceSSEEvent
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 64<<10), 32<<20)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			if current.name != "" || current.data != nil {
				events = append(events, current)
			}
			current = sourceSSEEvent{}
		case strings.HasPrefix(line, "event: "):
			current.name = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			current.data = append(current.data, strings.TrimPrefix(line, "data: ")...)
		}
	}
	if current.name != "" || current.data != nil {
		events = append(events, current)
	}
	return events
}

type sourceAuditPage struct {
	records  []jsonObject
	complete jsonObject
	errData  []byte
}

func parseAuditPage(body []byte) (sourceAuditPage, error) {
	var page sourceAuditPage
	for _, event := range parseSSE(body) {
		switch event.name {
		case "record":
			var row jsonObject
			if err := decodeJSONNumbers(event.data, &row); err != nil {
				return page, err
			}
			page.records = append(page.records, row)
		case "complete":
			if err := decodeJSONNumbers(event.data, &page.complete); err != nil {
				return page, err
			}
		case "error":
			page.errData = event.data
			return page, nil
		}
	}
	if page.complete == nil {
		return page, fmt.Errorf("audit stream ended without completion")
	}
	return page, nil
}

// jsonRecordTime orders records by Timestamp, or TimestampFirst for
// Connection records.
func jsonRecordTime(row jsonObject) any {
	if v, ok := row["Timestamp"]; ok {
		return v
	}
	return row["TimestampFirst"]
}

func auditStreamMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	start := time.Now()
	q := sourceQuery(r)
	offset := queryInt(q, "offset", 0)
	limit := 500
	if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 && v <= 500 {
		limit = v
	}
	countOnly := q.Get("countOnly") == "true"
	if !countOnly && offset+limit > maxMultiAuditWindow {
		RespondJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("offset+limit must not exceed %d across several captures; narrow with filter", maxMultiAuditWindow)})
		return
	}
	order := q.Get("sort")
	if order == "" {
		order = auditOrderStorage
	}
	window := offset + limit
	var lists [][]jsonObject
	total, scanned := 0, 0
	var missing *bufferedResponse
	found := false
	for _, src := range sources {
		rows, complete, errData, failed, err := fetchAuditWindow(r, src, single, q, window, countOnly)
		if err != nil {
			respondMergeError(w, r, err)
			return
		}
		if failed != nil {
			if failed.status == http.StatusNotFound {
				missing = failed
				continue
			}
			failed.relay(w)
			return
		}
		if errData != nil {
			writeSSEHeaders(w)
			_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", errData)
			return
		}
		found = true
		total += intField(complete, "total")
		scanned += intField(complete, "scanned")
		for _, row := range rows {
			addCapture(row, src)
		}
		lists = append(lists, rows)
	}
	if !found && missing != nil {
		missing.relay(w)
		return
	}
	writeSSEHeaders(w)
	count := 0
	if !countOnly {
		desc := order == auditOrderDesc
		merged := kWayMerge(lists, func(a, b jsonObject) bool {
			c := compareNumbers(jsonRecordTime(a), jsonRecordTime(b))
			if desc {
				return c > 0
			}
			return c < 0
		}, window)
		from, to := pageBounds(len(merged), offset, limit)
		for _, row := range merged[from:to] {
			data, err := json.Marshal(row)
			if err != nil {
				continue
			}
			if writeAuditRecordEvent(w, data) != nil {
				return
			}
			count++
		}
	}
	auditCompletion(w, r, total, scanned, count, offset, time.Since(start).Milliseconds(), countOnly, order)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func writeSSEHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
}

// fetchAuditWindow reads a source's first window matching records in pages of
// at most 500, the stream's own page limit.
func fetchAuditWindow(r *http.Request, src captureSource, single http.HandlerFunc, q url.Values, window int, countOnly bool) ([]jsonObject, jsonObject, []byte, *bufferedResponse, error) {
	var rows []jsonObject
	var first jsonObject
	next := 0
	for {
		page := cloneValues(q)
		page.Set("offset", strconv.Itoa(next))
		page.Set("limit", strconv.Itoa(max(1, min(500, window-len(rows)))))
		rec := runSource(r, src, single, page)
		if !rec.ok() {
			return nil, nil, nil, rec, nil
		}
		parsed, err := parseAuditPage(rec.body.Bytes())
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("capture %s: %w", src.ID, err)
		}
		if parsed.errData != nil {
			return nil, nil, parsed.errData, nil, nil
		}
		if first == nil {
			first = parsed.complete
		}
		rows = append(rows, parsed.records...)
		hasMore, _ := parsed.complete["hasMore"].(bool)
		next = intField(parsed.complete, "nextOffset")
		if countOnly || !hasMore || len(parsed.records) == 0 || len(rows) >= window {
			return rows, first, nil, nil, nil
		}
	}
}
