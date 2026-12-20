package webui

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
)

// displayChartMerge merges the display charts of several captures. Values of
// points with the same name (or bar category, or timestamp) are summed; a bar
// chart whose sources each list categories in descending order is re-ranked
// and, once a source may have hit its top-N cap, cut to the longest source.
// Ranked charts are approximate: an item outside every capture's own top-N is
// not counted.
func displayChartMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	q := sourceQuery(r)
	charts := make([]jsonObject, 0, len(sources))
	var header http.Header
	for _, src := range sources {
		rec := runSource(r, src, single, q)
		if !rec.ok() {
			rec.relay(w)
			return
		}
		var chart jsonObject
		if err := decodeJSONNumbers(rec.body.Bytes(), &chart); err != nil {
			respondMergeError(w, r, err)
			return
		}
		if header == nil {
			header = rec.header
		}
		charts = append(charts, chart)
	}
	out := mergeDisplayCharts(charts)
	refs := make([]captureRef, len(sources))
	for i, src := range sources {
		refs[i] = src.ref()
	}
	out["captures"] = refs
	for _, name := range []string{"Content-Language", "X-Netcap-Theme", "Cache-Control", "X-Netcap-Chart-Coverage"} {
		if v := header.Get(name); v != "" {
			w.Header().Set(name, v)
		}
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	RespondJSON(w, http.StatusOK, out)
}

// minChartTopN is the smallest top-N cap of the ranked display charts.
const minChartTopN = 10

func mergeDisplayCharts(charts []jsonObject) jsonObject {
	out := jsonObject{}
	for k, v := range charts[0] {
		out[k] = v
	}
	if _, ok := charts[0]["categories"].([]any); ok {
		mergeBarCharts(out, charts)
	} else {
		var series []any
		for _, chart := range charts {
			series = mergeSeries(series, chart["series"])
		}
		out["series"] = series
	}
	var links []jsonObject
	linkIndex := map[string]int{}
	var groups []any
	for _, chart := range charts {
		for _, link := range rowsOf(chart["links"]) {
			key := canonicalJSON(link["source"]) + "\x00" + canonicalJSON(link["target"])
			if i, ok := linkIndex[key]; ok {
				links[i]["value"] = addNumbers(links[i]["value"], link["value"])
				continue
			}
			linkIndex[key] = len(links)
			links = append(links, link)
		}
		if g, ok := chart["groups"].([]any); ok {
			groups = unionValues(groups, g)
		}
	}
	if links != nil {
		out["links"] = rowsValue(links)
	}
	if groups != nil {
		out["groups"] = groups
	}
	return out
}

// mergeSeries merges series by name and their points by name or timestamp.
func mergeSeries(dst []any, src any) []any {
	for _, s := range rowsOf(src) {
		name, _ := s["name"].(string)
		i := slices.IndexFunc(dst, func(have any) bool {
			row, _ := have.(jsonObject)
			return row != nil && row["name"] == name
		})
		if i < 0 {
			copied := jsonObject{}
			for k, v := range s {
				copied[k] = v
			}
			dst = append(dst, copied)
			continue
		}
		row := dst[i].(jsonObject)
		row["data"] = mergePoints(row["data"], s["data"])
	}
	return dst
}

func pointKey(p jsonObject) string {
	if name, _ := p["name"].(string); name != "" {
		return "n:" + name
	}
	if ts, _ := p["timestampNs"].(string); ts != "" {
		return "t:" + ts
	}
	return ""
}

func mergePoints(a, b any) []any {
	list, _ := a.([]any)
	out := slices.Clone(list)
	index := map[string]int{}
	for i, item := range out {
		if key := pointKey(asObject(item)); key != "" {
			index[key] = i
		}
	}
	for _, item := range rowsOf(b) {
		key := pointKey(item)
		i, ok := index[key]
		if key == "" || !ok {
			if key != "" {
				index[key] = len(out)
			}
			out = append(out, item)
			continue
		}
		have := asObject(out[i])
		merged := jsonObject{}
		for k, v := range have {
			merged[k] = v
		}
		merged["value"] = sumPointValues(have["value"], item["value"])
		if have["children"] != nil || item["children"] != nil {
			merged["children"] = mergePoints(have["children"], item["children"])
		}
		out[i] = merged
	}
	if timeline := len(out) > 0 && strings.HasPrefix(pointKey(asObject(out[0])), "t:"); timeline {
		slices.SortStableFunc(out, func(x, y any) int {
			xs, _ := asObject(x)["timestampNs"].(string)
			ys, _ := asObject(y)["timestampNs"].(string)
			return compareNumbers(json.Number(xs), json.Number(ys))
		})
	}
	return out
}

func sumPointValues(a, b any) any {
	if _, _, _, ok := numberValue(a); ok {
		if _, _, _, ok := numberValue(b); ok {
			return addNumbers(a, b)
		}
	}
	if a == nil {
		return b
	}
	return a
}

func mergeBarCharts(out jsonObject, charts []jsonObject) {
	var categories []string
	catIndex := map[string]int{}
	var seriesNames []string
	values := map[string][]any{}
	ranked := true
	longest := 0
	for _, chart := range charts {
		cats, _ := chart["categories"].([]any)
		longest = max(longest, len(cats))
		for _, c := range cats {
			name, _ := c.(string)
			if _, ok := catIndex[name]; !ok {
				catIndex[name] = len(categories)
				categories = append(categories, name)
				for _, sn := range seriesNames {
					values[sn] = append(values[sn], nil)
				}
			}
		}
		for si, s := range rowsOf(chart["series"]) {
			name, _ := s["name"].(string)
			if _, ok := values[name]; !ok {
				seriesNames = append(seriesNames, name)
				values[name] = make([]any, len(categories))
			}
			data := rowsOf(s["data"])
			for i, point := range data {
				if i >= len(cats) {
					break
				}
				if si == 0 && i > 0 && compareNumbers(point["value"], data[i-1]["value"]) > 0 {
					ranked = false
				}
				cat, _ := cats[i].(string)
				idx := catIndex[cat]
				values[name][idx] = sumPointValues(values[name][idx], point["value"])
			}
		}
	}
	order := make([]int, len(categories))
	for i := range order {
		order[i] = i
	}
	if ranked && len(seriesNames) > 0 && len(charts) > 1 {
		first := values[seriesNames[0]]
		slices.SortStableFunc(order, func(a, b int) int { return compareNumbers(first[b], first[a]) })
		// Every ranked chart caps at 10 or more items, so a shorter source
		// listed everything it had.
		if longest >= minChartTopN {
			order = order[:min(len(order), longest)]
		}
	}
	cats := make([]any, len(order))
	for i, idx := range order {
		cats[i] = categories[idx]
	}
	series := make([]any, 0, len(seriesNames))
	for _, name := range seriesNames {
		data := make([]any, len(order))
		for i, idx := range order {
			v := values[name][idx]
			if v == nil {
				v = json.Number("0")
			}
			data[i] = jsonObject{"value": v}
		}
		series = append(series, jsonObject{"name": name, "data": data})
	}
	out["categories"] = cats
	out["series"] = series
}

func asObject(v any) jsonObject {
	obj, _ := v.(jsonObject)
	if obj == nil {
		return jsonObject{}
	}
	return obj
}
