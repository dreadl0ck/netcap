package webui

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// A multiMerger answers a request that selects more than one capture. single
// is the route's ordinary handler; runSource executes it once per capture.
type multiMerger func(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc)

// multiCaptureRoute reports whether a path answers multi-capture selections;
// the selection middleware answers every other path with 409.
func multiCaptureRoute(path string) bool {
	_, ok := multiCaptureMerger(path)
	return ok
}

func multiCaptureMerger(path string) (multiMerger, bool) {
	if merge, ok := multiCaptureMergers[path]; ok {
		return merge, true
	}
	for pattern, merge := range multiCaptureMergers {
		if strings.HasSuffix(pattern, "/") && strings.HasPrefix(path, pattern) {
			return merge, true
		}
	}
	return nil, false
}

// multiCapture wraps a route handler so a multi-capture selection reaches the
// route's merger instead.
func (s *Server) multiCapture(pattern string, single http.HandlerFunc) http.HandlerFunc {
	merge, ok := multiCaptureMergers[pattern]
	if !ok {
		panic("no multi-capture merger for " + pattern)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		selected, _ := r.Context().Value(captureSelectionKey{}).(captureSelection)
		if !selected.multi() {
			single(w, r)
			return
		}
		merge(w, r, selected.Sources, single)
	}
}

// nativeMulti marks handlers that read every selected source themselves.
func nativeMulti(w http.ResponseWriter, r *http.Request, _ []captureSource, single http.HandlerFunc) {
	single(w, r)
}

// singleOnly answers a multi selection with 409 on a route that otherwise
// shares a prefix with mergeable routes.
func singleOnly(w http.ResponseWriter) {
	writeSelectionError(w, errSingleCaptureRequired())
}

type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	b.WriteHeader(http.StatusOK)
	return b.body.Write(p)
}

func (b *bufferedResponse) Flush() {}

func (b *bufferedResponse) ok() bool { return b.status >= 200 && b.status < 300 }

// relay copies a per-source response, such as a source's error, to the client.
func (b *bufferedResponse) relay(w http.ResponseWriter) {
	for _, name := range []string{"Content-Type", "X-Content-Type-Options"} {
		if v := b.header.Get(name); v != "" {
			w.Header().Set(name, v)
		}
	}
	w.WriteHeader(b.status)
	_, _ = w.Write(b.body.Bytes())
}

// sourceQuery is the request's query without the scope selection.
func sourceQuery(r *http.Request) url.Values {
	q := r.URL.Query()
	q.Del("scope")
	return q
}

// runSource executes single for one capture, as if the request had selected
// it explicitly.
func runSource(r *http.Request, src captureSource, single http.HandlerFunc, q url.Values) *bufferedResponse {
	selected := src.selection
	selected.Sources = []captureSource{src}
	sub := r.Clone(context.WithValue(r.Context(), captureSelectionKey{}, selected))
	sub.URL.RawQuery = q.Encode()
	sub.RequestURI = sub.URL.RequestURI()
	rec := &bufferedResponse{header: http.Header{}}
	single(rec, sub)
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	return rec
}

func decodeJSONNumbers(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(v)
}

type jsonObject = map[string]any

// sourceObject runs single for src and decodes a JSON object response. A
// non-2xx response is returned for relaying.
func sourceObject(r *http.Request, src captureSource, single http.HandlerFunc, q url.Values) (jsonObject, *bufferedResponse, error) {
	rec := runSource(r, src, single, q)
	if !rec.ok() {
		return nil, rec, nil
	}
	var obj jsonObject
	if err := decodeJSONNumbers(rec.body.Bytes(), &obj); err != nil {
		return nil, nil, fmt.Errorf("capture %s: %w", src.ID, err)
	}
	return obj, nil, nil
}

func respondMergeError(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() != nil {
		return
	}
	RespondJSON(w, http.StatusInternalServerError, map[string]string{"error": "Cannot merge capture responses: " + err.Error()})
}

func rowsOf(v any) []jsonObject {
	list, _ := v.([]any)
	rows := make([]jsonObject, 0, len(list))
	for _, item := range list {
		if row, ok := item.(jsonObject); ok {
			rows = append(rows, row)
		}
	}
	return rows
}

func rowsValue(rows []jsonObject) []any {
	out := make([]any, len(rows))
	for i, row := range rows {
		out[i] = row
	}
	return out
}

// addCapture lists src on row once.
func addCapture(row jsonObject, src captureSource) {
	refs, _ := row["captures"].([]captureRef)
	if !slices.ContainsFunc(refs, func(ref captureRef) bool { return ref.ID == src.ID }) {
		refs = append(refs, src.ref())
	}
	row["captures"] = refs
}

func mergeCaptures(dst, src jsonObject) {
	refs, _ := dst["captures"].([]captureRef)
	for _, ref := range asCaptureRefs(src["captures"]) {
		if !slices.ContainsFunc(refs, func(have captureRef) bool { return have.ID == ref.ID }) {
			refs = append(refs, ref)
		}
	}
	dst["captures"] = refs
}

func asCaptureRefs(v any) []captureRef {
	refs, _ := v.([]captureRef)
	return refs
}

// ---- numbers ----

func numberValue(v any) (int64, float64, bool, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, float64(i), true, true
		}
		f, err := n.Float64()
		return 0, f, false, err == nil
	case int:
		return int64(n), float64(n), true, true
	case int64:
		return n, float64(n), true, true
	case float64:
		return 0, n, false, true
	}
	return 0, 0, false, false
}

func compareNumbers(a, b any) int {
	ai, af, aInt, aok := numberValue(a)
	bi, bf, bInt, bok := numberValue(b)
	switch {
	case !aok && !bok:
		return 0
	case !aok:
		return -1
	case !bok:
		return 1
	case aInt && bInt:
		return cmp.Compare(ai, bi)
	}
	return cmp.Compare(af, bf)
}

func isZeroNumber(v any) bool {
	i, f, isInt, ok := numberValue(v)
	return !ok || (isInt && i == 0) || (!isInt && f == 0)
}

func addNumbers(a, b any) any {
	ai, af, aInt, aok := numberValue(a)
	bi, bf, bInt, bok := numberValue(b)
	switch {
	case !aok:
		return b
	case !bok:
		return a
	case aInt && bInt && !((bi > 0 && ai > math.MaxInt64-bi) || (bi < 0 && ai < math.MinInt64-bi)):
		return json.Number(strconv.FormatInt(ai+bi, 10))
	}
	return json.Number(strconv.FormatFloat(af+bf, 'f', -1, 64))
}

func intField(obj jsonObject, field string) int {
	i, f, isInt, ok := numberValue(obj[field])
	switch {
	case !ok:
		return 0
	case isInt:
		return int(i)
	}
	return int(f)
}

// ---- row merging ----

type mergeRule uint8

const (
	ruleDefault mergeRule = iota
	ruleKeep
	ruleSum
	ruleMin // smallest non-zero
	ruleMax
	ruleAnd
	ruleConcat
)

// rowSpec says how rows describing the same entity in several captures merge.
// Unlisted numbers keep the first non-zero value (sumNumbers flips that),
// strings keep the first non-empty value, booleans OR, arrays union and
// objects merge recursively.
type rowSpec struct {
	key        func(jsonObject) string
	rules      map[string]mergeRule
	nested     map[string]*rowSpec // arrays of objects merged by their own key
	lenOf      map[string]string   // count field -> array field it counts
	sumNumbers bool
}

func keyFields(fields ...string) func(jsonObject) string {
	return func(row jsonObject) string {
		parts := make([]string, len(fields))
		for i, field := range fields {
			parts[i] = fmt.Sprint(row[field])
		}
		return strings.Join(parts, "\x00")
	}
}

func fieldRules(pairs map[mergeRule][]string) map[string]mergeRule {
	out := map[string]mergeRule{}
	for rule, fields := range pairs {
		for _, field := range fields {
			out[field] = rule
		}
	}
	return out
}

var sumObjects = &rowSpec{sumNumbers: true}

func (spec *rowSpec) merge(dst, src jsonObject) {
	for field, value := range src {
		if field == "captures" {
			continue
		}
		dst[field] = spec.mergeValue(field, dst[field], value)
	}
	if _, ok := src["captures"]; ok {
		mergeCaptures(dst, src)
	}
	for count, list := range spec.lenOf {
		if items, ok := dst[list].([]any); ok {
			dst[count] = json.Number(strconv.Itoa(len(items)))
		}
	}
}

func (spec *rowSpec) mergeValue(field string, a, b any) any {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	rule := spec.rules[field]
	switch av := a.(type) {
	case json.Number:
		switch {
		case rule == ruleSum || (rule == ruleDefault && spec.sumNumbers):
			return addNumbers(a, b)
		case rule == ruleMin:
			if isZeroNumber(a) || (!isZeroNumber(b) && compareNumbers(b, a) < 0) {
				return b
			}
		case rule == ruleMax:
			if compareNumbers(b, a) > 0 {
				return b
			}
		case isZeroNumber(a):
			return b
		}
		return a
	case bool:
		bv, _ := b.(bool)
		if rule == ruleAnd {
			return av && bv
		}
		if rule == ruleKeep {
			return av
		}
		return av || bv
	case string:
		if av == "" {
			return b
		}
		return a
	case []any:
		bv, _ := b.([]any)
		if nested := spec.nested[field]; nested != nil && nested.key != nil {
			return rowsValue(mergeKeyed(nested, rowsOf(av), rowsOf(bv)))
		}
		if rule == ruleConcat {
			return append(slices.Clone(av), bv...)
		}
		return unionValues(av, bv)
	case jsonObject:
		bv, ok := b.(jsonObject)
		if !ok {
			return a
		}
		nested := spec.nested[field]
		if nested == nil {
			nested = &rowSpec{sumNumbers: spec.sumNumbers}
		}
		out := make(jsonObject, len(av))
		for k, v := range av {
			out[k] = v
		}
		nested.merge(out, bv)
		return out
	}
	return a
}

func unionValues(a, b []any) []any {
	out := slices.Clone(a)
	seen := make(map[string]bool, len(a)+len(b))
	for _, v := range a {
		seen[canonicalJSON(v)] = true
	}
	for _, v := range b {
		if key := canonicalJSON(v); !seen[key] {
			seen[key] = true
			out = append(out, v)
		}
	}
	return out
}

func canonicalJSON(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}

func mergeKeyed(spec *rowSpec, a, b []jsonObject) []jsonObject {
	var m keyedRows
	for _, row := range a {
		m.add(spec, row)
	}
	for _, row := range b {
		m.add(spec, row)
	}
	return m.rows
}

// keyedRows merges inventory rows by their natural key, in first-seen order.
type keyedRows struct {
	rows  []jsonObject
	index map[string]int
}

func (m *keyedRows) add(spec *rowSpec, row jsonObject) {
	if m.index == nil {
		m.index = map[string]int{}
	}
	key := spec.key(row)
	if i, ok := m.index[key]; ok {
		spec.merge(m.rows[i], row)
		return
	}
	m.index[key] = len(m.rows)
	m.rows = append(m.rows, row)
}

// ---- ordering ----

type rowLess func(a, b jsonObject) bool

func byNumber(field string, desc bool) rowLess {
	return func(a, b jsonObject) bool {
		c := compareNumbers(a[field], b[field])
		if desc {
			return c > 0
		}
		return c < 0
	}
}

// sortRows sorts stably, so equal rows keep source order.
func sortRows(rows []jsonObject, less rowLess) {
	slices.SortStableFunc(rows, func(a, b jsonObject) int {
		switch {
		case less(a, b):
			return -1
		case less(b, a):
			return 1
		}
		return 0
	})
}

// kWayMerge merges per-source lists by repeatedly taking the least head; ties
// go to the earlier source. A merged prefix of n rows uses at most n rows of
// each list, so merging per-source windows of offset+limit rows yields the
// same page as merging everything. limit < 0 merges everything.
func kWayMerge(lists [][]jsonObject, less rowLess, limit int) []jsonObject {
	total := 0
	for _, list := range lists {
		total += len(list)
	}
	if limit < 0 || limit > total {
		limit = total
	}
	heads := make([]int, len(lists))
	out := make([]jsonObject, 0, limit)
	for len(out) < limit {
		best := -1
		for i, list := range lists {
			if heads[i] >= len(list) {
				continue
			}
			if best < 0 || (less != nil && less(list[heads[i]], lists[best][heads[best]])) {
				best = i
			}
		}
		out = append(out, lists[best][heads[best]])
		heads[best]++
	}
	return out
}

func pageBounds(n, offset, limit int) (int, int) {
	start := min(max(offset, 0), n)
	if limit < 0 {
		return start, n
	}
	return start, min(n, start+limit)
}

func queryInt(q url.Values, name string, fallback int) int {
	if v, err := strconv.Atoi(q.Get(name)); err == nil && v >= 0 {
		return v
	}
	return fallback
}

// ---- mergers ----

// inventoryMerge merges keyed inventory rows (hosts by address, domains by
// name, ...) across every source, then applies order. Every row lists the
// captures it was seen in, and totalCount is the merged row count.
type inventoryMerge struct {
	list  string
	spec  *rowSpec
	order rowLess
	// top adjusts the response from every source's top-level object.
	top func(out jsonObject, objects []jsonObject, sources []captureSource)
}

func (m inventoryMerge) merger() multiMerger {
	return func(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
		q := sourceQuery(r)
		if q.Get("mcpPage") == "true" {
			singleOnly(w)
			return
		}
		var merged keyedRows
		objects := make([]jsonObject, 0, len(sources))
		for _, src := range sources {
			obj, failed, err := sourceObject(r, src, single, q)
			if err != nil {
				respondMergeError(w, r, err)
				return
			}
			if failed != nil {
				failed.relay(w)
				return
			}
			objects = append(objects, obj)
			for _, row := range rowsOf(obj[m.list]) {
				addCapture(row, src)
				merged.add(m.spec, row)
			}
		}
		if m.order != nil {
			sortRows(merged.rows, m.order)
		}
		out := jsonObject{}
		for k, v := range objects[0] {
			out[k] = v
		}
		out[m.list] = rowsValue(merged.rows)
		out["totalCount"] = len(merged.rows)
		if m.top != nil {
			m.top(out, objects, sources)
		}
		RespondJSON(w, http.StatusOK, out)
	}
}

// recordMerge concatenates record-level rows (one row = one record of one
// capture) in a k-way merge on order. With paging, each source contributes its
// first offset+limit rows, fetched in pages of at most maxLimit.
type recordMerge struct {
	list         string
	order        func(q url.Values) rowLess
	totals       []string
	paged        bool
	defaultLimit int // 0: no limit unless the request sets one
	maxLimit     int // largest limit a source accepts; 0 means unbounded
	nestedRows   []string
	drop         []string // top-level fields that describe one capture only
}

func (m recordMerge) merger() multiMerger {
	return func(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
		q := sourceQuery(r)
		if q.Get("mcpPage") == "true" {
			singleOnly(w)
			return
		}
		offset, limit := 0, -1
		if m.paged {
			offset = queryInt(q, "offset", 0)
			limit = m.defaultLimit
			if q.Has("limit") {
				limit = queryInt(q, "limit", limit)
			} else if limit == 0 {
				limit = -1
			}
		}
		window := -1
		if limit >= 0 {
			window = offset + limit
		}
		var less rowLess
		if m.order != nil {
			less = m.order(q)
		}
		lists := make([][]jsonObject, 0, len(sources))
		var template jsonObject
		totals := map[string]any{}
		for _, src := range sources {
			rows, first, failed, err := m.fetch(r, src, single, q, window)
			if err != nil {
				respondMergeError(w, r, err)
				return
			}
			if failed != nil {
				failed.relay(w)
				return
			}
			if template == nil {
				template = first
			}
			for _, field := range m.totals {
				if v, ok := first[field]; ok {
					totals[field] = addNumbers(totals[field], v)
				}
			}
			for _, row := range rows {
				addCapture(row, src)
				for _, field := range m.nestedRows {
					for _, nested := range rowsOf(row[field]) {
						addCapture(nested, src)
					}
				}
			}
			lists = append(lists, rows)
		}
		merged := kWayMerge(lists, less, window)
		start, end := pageBounds(len(merged), offset, limit)
		out := jsonObject{}
		for k, v := range template {
			out[k] = v
		}
		for field, v := range totals {
			out[field] = v
		}
		for _, field := range m.drop {
			delete(out, field)
		}
		out[m.list] = rowsValue(merged[start:end])
		RespondJSON(w, http.StatusOK, out)
	}
}

// fetch returns a source's first window rows (all rows for window < 0) and its
// first response object.
func (m recordMerge) fetch(r *http.Request, src captureSource, single http.HandlerFunc, q url.Values, window int) ([]jsonObject, jsonObject, *bufferedResponse, error) {
	if !m.paged || window < 0 {
		page := cloneValues(q)
		if m.paged {
			page.Del("offset")
			page.Del("limit")
		}
		obj, failed, err := sourceObject(r, src, single, page)
		if obj == nil {
			return nil, nil, failed, err
		}
		return rowsOf(obj[m.list]), obj, nil, nil
	}
	var rows []jsonObject
	var first jsonObject
	for len(rows) < window {
		size := window - len(rows)
		if m.maxLimit > 0 {
			size = min(size, m.maxLimit)
		}
		page := cloneValues(q)
		page.Set("offset", strconv.Itoa(len(rows)))
		page.Set("limit", strconv.Itoa(size))
		obj, failed, err := sourceObject(r, src, single, page)
		if obj == nil {
			return nil, nil, failed, err
		}
		if first == nil {
			first = obj
		}
		got := rowsOf(obj[m.list])
		rows = append(rows, got...)
		if len(got) == 0 || len(rows) >= intField(obj, "totalCount") {
			break
		}
	}
	if first == nil {
		first = jsonObject{}
	}
	return rows, first, nil, nil
}

func cloneValues(q url.Values) url.Values {
	out := make(url.Values, len(q))
	for k, v := range q {
		out[k] = slices.Clone(v)
	}
	return out
}

func timestampOrder(field string, descDefault bool) func(url.Values) rowLess {
	return func(q url.Values) rowLess {
		desc := descDefault
		switch strings.ToLower(q.Get("sort")) {
		case "asc":
			desc = false
		case "desc":
			desc = true
		}
		return byNumber(field, desc)
	}
}

func fixedOrder(less rowLess) func(url.Values) rowLess {
	return func(url.Values) rowLess { return less }
}

// objectSumMerge merges whole JSON objects: numbers sum, arrays union, nested
// objects merge recursively.
func objectSumMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	q := sourceQuery(r)
	var out jsonObject
	for _, src := range sources {
		obj, failed, err := sourceObject(r, src, single, q)
		if err != nil {
			respondMergeError(w, r, err)
			return
		}
		if failed != nil {
			failed.relay(w)
			return
		}
		if out == nil {
			out = obj
			continue
		}
		sumObjects.merge(out, obj)
	}
	RespondJSON(w, http.StatusOK, out)
}

// handleAPI registers an API route, routing multi-capture selections to the
// route's merger when it has one.
func (s *Server) handleAPI(mux *http.ServeMux, pattern string, h http.HandlerFunc) {
	if _, ok := multiCaptureMergers[pattern]; ok {
		h = s.multiCapture(pattern, h)
	}
	mux.HandleFunc(pattern, h)
}
