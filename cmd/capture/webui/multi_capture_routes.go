package webui

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// multiCaptureMergers lists every route that answers a selection of more than
// one capture (scope=all, or repeated scope=<id>). The selection middleware
// answers all other routes with 409 single_capture_required. Keys ending in
// "/" are prefixes.
var multiCaptureMergers = map[string]multiMerger{
	// Handlers that read every selected capture themselves.
	"/api/audit-stats":       nativeMulti,
	"/api/files/audit":       nativeMulti,
	"/api/files/logs":        nativeMulti,
	"/api/chart/data":        nativeMulti,
	"/api/chart/fields":      nativeMulti,
	"/api/visualize/geo-all": nativeMulti,
	"/api/audit/":            auditRecordsMerge,
	"/api/menu-counts":       objectSumMerge,
	"/api/hosts":             hostsMerge.merger(),
	"/api/devices":           devicesMerge.merger(),
	"/api/services":          servicesMerge.merger(),
	"/api/software":          softwareMerge.merger(),
	"/api/domains":           domainsMerge.merger(),
	"/api/certificates":      certificatesMerge.merger(),
	"/api/fingerprints":      fingerprintsMerge,
	"/api/vulnerabilities":   vulnerabilitiesMerge,
	"/api/secrets":           recordMerge{list: "secrets", order: fixedOrder(byNumber("timestamp", false)), totals: []string{"totalCount"}}.merger(),
	"/api/auth-activity":     authActivityMerge,
	"/api/http":              recordMerge{list: "http", order: fixedOrder(byNumber("timestamp", true)), totals: []string{"totalCount"}}.merger(),
	"/api/connections":       recordMerge{list: "connections", order: fixedOrder(byNumber("timestampFirst", false)), totals: []string{"totalCount"}, paged: true, maxLimit: 1000}.merger(),
	// Paths stay relative to their capture; downloads name it with scope=<id>.
	"/api/extracted-files":      recordMerge{list: "files", totals: []string{"totalCount"}, drop: []string{"filesDir"}}.merger(),
	"/api/alerts":               recordMerge{list: "alerts", order: timestampOrder("timestamp", true), totals: []string{"totalCount", "skippedOversizedAlerts"}, paged: true, defaultLimit: 100}.merger(),
	"/api/rules/execute":        nativeMulti,
	"/api/rules/execute-all":    nativeMulti,
	"/api/yara/scan":            nativeMulti,
	"/api/yara/scan-file":       nativeMulti,
	"/api/alerts/grouped":       groupedAlertsMerge,
	"/api/alerts/stats":         alertStatsMerge,
	"/api/hosts/top-talkers":    displayChartMerge,
	"/api/hosts/applications":   displayChartMerge,
	"/api/hosts/protocols":      displayChartMerge,
	"/api/devices/mac-vendors":  displayChartMerge,
	"/api/devices/hardware":     displayChartMerge,
	"/api/connections/duration": displayChartMerge,
	"/api/http/top-hosts":       displayChartMerge,
	"/api/http/status-codes":    displayChartMerge,
	"/api/http/methods":         displayChartMerge,
	"/api/http/content-types":   displayChartMerge,
	"/api/secrets/by-service":   displayChartMerge,
	"/api/secrets/timeline":     displayChartMerge,
	"/api/secrets/usernames":    displayChartMerge,
	"/api/secrets/flows":        displayChartMerge,

	"/api/hosts/traffic-distribution":              displayChartMerge,
	"/api/devices/operating-systems":               displayChartMerge,
	"/api/devices/applications":                    displayChartMerge,
	"/api/devices/traffic-distribution":            displayChartMerge,
	"/api/connections/top-by-traffic":              displayChartMerge,
	"/api/connections/protocols":                   displayChartMerge,
	"/api/connections/applications":                displayChartMerge,
	"/api/certificates/top-issuers":                displayChartMerge,
	"/api/certificates/status-distribution":        displayChartMerge,
	"/api/certificates/key-algorithms":             displayChartMerge,
	"/api/certificates/expiration-timeline":        displayChartMerge,
	"/api/services/top-by-traffic":                 displayChartMerge,
	"/api/services/protocols":                      displayChartMerge,
	"/api/services/top-ports":                      displayChartMerge,
	"/api/services/top-products":                   displayChartMerge,
	"/api/domains/top-by-queries":                  displayChartMerge,
	"/api/domains/tlds":                            displayChartMerge,
	"/api/domains/record-types":                    displayChartMerge,
	"/api/domains/subdomain-distribution":          displayChartMerge,
	"/api/fingerprints/type-distribution":          displayChartMerge,
	"/api/fingerprints/top-ja4":                    displayChartMerge,
	"/api/fingerprints/top-ja4ssh":                 displayChartMerge,
	"/api/fingerprints/hosts-per-fingerprint":      displayChartMerge,
	"/api/software/top-products":                   displayChartMerge,
	"/api/software/vendors":                        displayChartMerge,
	"/api/software/operating-systems":              displayChartMerge,
	"/api/software/versions":                       displayChartMerge,
	"/api/vulnerabilities/severity":                displayChartMerge,
	"/api/vulnerabilities/top-vulnerable-software": displayChartMerge,
	"/api/vulnerabilities/access-vectors":          displayChartMerge,
	"/api/vulnerabilities/exploit-types":           displayChartMerge,
	"/api/vulnerabilities/top-affected-hosts":      displayChartMerge,
}

var portsSpec = &rowSpec{key: keyFields("port", "protocol"), rules: fieldRules(map[mergeRule][]string{ruleSum: {"packets", "bytes"}})}

var hostsMerge = inventoryMerge{
	list: "hosts",
	spec: &rowSpec{
		key: keyFields("addr"),
		rules: fieldRules(map[mergeRule][]string{
			ruleSum: {"numPackets", "bytes"},
			ruleMin: {"timestampFirst"},
			ruleMax: {"timestampLast", "protocolsCount", "snisCount", "srcPortsCount", "dstPortsCount", "contactedPortsCount"},
		}),
		nested: map[string]*rowSpec{
			"topProtocols":      {key: keyFields("name"), rules: fieldRules(map[mergeRule][]string{ruleSum: {"packets"}})},
			"topSrcPorts":       portsSpec,
			"topDstPorts":       portsSpec,
			"topContactedPorts": portsSpec,
		},
	},
	order: byNumber("numPackets", true),
	// Host identity reports are per capture; they are listed, not merged.
	top: func(out jsonObject, objects []jsonObject, sources []captureSource) {
		identities := make([]any, len(objects))
		for i, obj := range objects {
			identities[i] = jsonObject{"capture": sources[i].ref(), "identity": obj["identity"]}
		}
		out["identity"] = jsonObject{"state": "multi_capture"}
		out["identities"] = identities
	},
}

var devicesMerge = inventoryMerge{
	list: "devices",
	spec: &rowSpec{
		key:   keyFields("macAddr"),
		rules: fieldRules(map[mergeRule][]string{ruleSum: {"numPackets", "bytes"}, ruleMin: {"timestamp"}}),
		lenOf: map[string]string{"numDeviceIPs": "deviceIPs", "numContacts": "contacts"},
	},
	order: byNumber("numPackets", true),
}

var servicesMerge = inventoryMerge{
	list: "services",
	spec: &rowSpec{
		key:   keyFields("ip", "port", "protocol", "name"),
		rules: fieldRules(map[mergeRule][]string{ruleSum: {"numFlows", "bytesServer", "bytesClient"}, ruleMin: {"timestamp"}}),
	},
	order: func(a, b jsonObject) bool {
		return compareNumbers(addNumbers(a["bytesServer"], a["bytesClient"]), addNumbers(b["bytesServer"], b["bytesClient"])) > 0
	},
}

var softwareMerge = inventoryMerge{
	list: "software",
	spec: &rowSpec{
		key:   keyFields("product", "vendor", "version"),
		rules: fieldRules(map[mergeRule][]string{ruleSum: {"count"}, ruleMin: {"firstSeen"}, ruleMax: {"lastSeen"}, ruleConcat: {"observations"}}),
	},
	order: byNumber("count", true),
}

var domainsMerge = inventoryMerge{
	list: "domains",
	spec: &rowSpec{
		key:   keyFields("domain"),
		rules: fieldRules(map[mergeRule][]string{ruleSum: {"queryCount"}, ruleMin: {"firstSeen"}, ruleMax: {"lastSeen", "uniqueClients"}}),
		nested: map[string]*rowSpec{
			// Medians and percentiles do not add; the larger one is kept.
			"dnsTransactions": {sumNumbers: true, rules: fieldRules(map[mergeRule][]string{ruleMax: {"rttMedianNs", "rttP95Ns"}})},
		},
	},
	order: byNumber("queryCount", true),
}

var certificatesMerge = inventoryMerge{
	list: "certificates",
	spec: &rowSpec{
		key: func(row jsonObject) string {
			if fp, _ := row["sha256Fingerprint"].(string); fp != "" {
				return fp
			}
			return keyFields("serialNumber", "issuerCommonName")(row)
		},
		rules: fieldRules(map[mergeRule][]string{ruleSum: {"seenCount"}, ruleMin: {"firstSeen", "timestamp"}, ruleMax: {"lastSeen"}, ruleKeep: {"isExpired", "isNotYetValid"}}),
	},
	order: byNumber("seenCount", true),
}

var fingerprintRowSpec = &rowSpec{
	key:   keyFields("type", "fingerprint"),
	rules: fieldRules(map[mergeRule][]string{ruleSum: {"count"}, ruleMin: {"firstSeen"}, ruleMax: {"lastSeen", "hostsTotal", "communityIdsTotal"}}),
}

// fingerprintsMerge reads every filtered fingerprint of each source, merges
// them by type and value, then sorts and pages like the single handler. Stats
// are summed per capture, so a fingerprint in two captures counts twice there.
func fingerprintsMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	q := sourceQuery(r)
	var merged keyedRows
	var stats jsonObject
	partial := false
	for _, src := range sources {
		for offset := 0; ; {
			page := cloneValues(q)
			page.Set("offset", itoa(offset))
			page.Set("limit", itoa(maxFingerprintsLimit))
			obj, failed, err := sourceObject(r, src, single, page)
			if err != nil {
				respondMergeError(w, r, err)
				return
			}
			if failed != nil {
				failed.relay(w)
				return
			}
			if offset == 0 {
				if s, _ := obj["stats"].(jsonObject); s != nil {
					if stats == nil {
						stats = s
					} else {
						sumObjects.merge(stats, s)
					}
				}
				p, _ := obj["partial"].(bool)
				partial = partial || p
			}
			rows := rowsOf(obj["fingerprints"])
			for _, row := range rows {
				addCapture(row, src)
				merged.add(fingerprintRowSpec, row)
			}
			offset += len(rows)
			if len(rows) == 0 || offset >= intField(obj, "totalCount") {
				break
			}
		}
	}
	opts := parseFingerprintListOptions(q)
	sortRows(merged.rows, fingerprintOrder(opts.sortField, opts.sortOrder))
	start, end := pageBounds(len(merged.rows), opts.offset, opts.limit)
	out := jsonObject{
		"fingerprints": rowsValue(merged.rows[start:end]),
		"totalCount":   len(merged.rows),
		"offset":       opts.offset,
		"limit":        opts.limit,
		"stats":        stats,
	}
	if partial {
		out["partial"] = true
	}
	RespondJSON(w, http.StatusOK, out)
}

func fingerprintOrder(field, order string) rowLess {
	asc := order == "asc"
	return func(a, b jsonObject) bool {
		var c int
		switch field {
		case "fingerprint", "type":
			c = strings.Compare(asString(a[field]), asString(b[field]))
		case "hosts":
			c = compareNumbers(len(asList(a["hosts"])), len(asList(b["hosts"])))
		default:
			c = compareNumbers(a["count"], b["count"])
		}
		if c == 0 {
			c = strings.Compare(asString(a["fingerprint"])+asString(a["type"]), asString(b["fingerprint"])+asString(b["type"]))
			return c < 0
		}
		if asc {
			return c < 0
		}
		return c > 0
	}
}

var vulnerabilityLists = map[string]struct {
	spec  *rowSpec
	order rowLess
}{
	"vulnerabilities": {&rowSpec{key: keyFields("id"), rules: fieldRules(map[mergeRule][]string{ruleSum: {"count"}, ruleMax: {"affected"}})}, byNumber("count", true)},
	"exploits":        {&rowSpec{key: keyFields("id"), rules: fieldRules(map[mergeRule][]string{ruleSum: {"count"}, ruleMax: {"affected"}})}, byNumber("count", true)},
	"affectedHosts":   {&rowSpec{key: keyFields("host"), rules: fieldRules(map[mergeRule][]string{ruleMax: {"vulnerabilities", "exploits", "softwareCount"}})}, byNumber("vulnerabilities", true)},
}

func vulnerabilitiesMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	q := sourceQuery(r)
	merged := map[string]*keyedRows{}
	var template jsonObject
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
		if template == nil {
			template = obj
		}
		for list, def := range vulnerabilityLists {
			if merged[list] == nil {
				merged[list] = &keyedRows{}
			}
			for _, row := range rowsOf(obj[list]) {
				addCapture(row, src)
				merged[list].add(def.spec, row)
			}
		}
	}
	out := jsonObject{}
	for k, v := range template {
		out[k] = v
	}
	for list, def := range vulnerabilityLists {
		sortRows(merged[list].rows, def.order)
		out[list] = rowsValue(merged[list].rows)
	}
	out["totalVulns"] = len(merged["vulnerabilities"].rows)
	out["totalExploits"] = len(merged["exploits"].rows)
	RespondJSON(w, http.StatusOK, out)
}

var groupedAlertSpec = &rowSpec{
	key: keyFields("groupId"),
	rules: fieldRules(map[mergeRule][]string{
		ruleSum: {"count", "resolvedCount"}, ruleMin: {"firstSeen"}, ruleMax: {"lastSeen"},
		ruleAnd: {"resolved"}, ruleConcat: {"sampleAlerts"},
	}),
}

// groupedAlertsMerge merges every group of each source by groupId, then
// filters, sorts and pages like the single handler.
func groupedAlertsMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	q := sourceQuery(r)
	if q.Get("mcpPage") == "true" {
		singleOnly(w)
		return
	}
	all := cloneValues(q)
	all.Set("offset", "0")
	all.Set("limit", itoa(1<<30))
	var merged keyedRows
	skipped := any(json.Number("0"))
	for _, src := range sources {
		obj, failed, err := sourceObject(r, src, single, all)
		if err != nil {
			respondMergeError(w, r, err)
			return
		}
		if failed != nil {
			failed.relay(w)
			return
		}
		skipped = addNumbers(skipped, obj["skippedOversizedAlerts"])
		for _, row := range rowsOf(obj["groups"]) {
			addCapture(row, src)
			for _, sample := range rowsOf(row["sampleAlerts"]) {
				addCapture(sample, src)
			}
			merged.add(groupedAlertSpec, row)
		}
	}
	typed := make([]GroupedAlert, 0, len(merged.rows))
	byID := make(map[string]jsonObject, len(merged.rows))
	total := 0
	for _, row := range merged.rows {
		if samples := rowsOf(row["sampleAlerts"]); len(samples) > 5 {
			row["sampleAlerts"] = rowsValue(samples[:5])
		}
		data, _ := json.Marshal(row)
		var group GroupedAlert
		if err := json.Unmarshal(data, &group); err != nil {
			respondMergeError(w, r, err)
			return
		}
		typed = append(typed, group)
		byID[group.GroupID] = row
		total += group.Count
	}
	sortBy, sortOrder := q.Get("sortBy"), q.Get("sort")
	if sortBy == "" {
		sortBy = "lastSeen"
	}
	if sortOrder == "" {
		sortOrder = "desc"
	}
	sortGroupedAlerts(typed, sortBy, sortOrder)
	limit := 100
	if v := queryInt(q, "limit", 0); v > 0 {
		limit = v
	}
	start, end := pageBounds(len(typed), queryInt(q, "offset", 0), limit)
	groups := make([]any, 0, end-start)
	for _, group := range typed[start:end] {
		groups = append(groups, byID[group.GroupID])
	}
	RespondJSON(w, http.StatusOK, jsonObject{
		"groups": groups, "totalCount": total, "groupCount": len(typed), "skippedOversizedAlerts": skipped,
	})
}

// alertStatsMerge sums the per-capture statistics. groupCount sums too, so a
// group present in two captures counts twice.
func alertStatsMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	q := sourceQuery(r)
	var out jsonObject
	var recent [][]jsonObject
	maxRecent := 0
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
		rows := rowsOf(obj["recentAlerts"])
		for _, row := range rows {
			addCapture(row, src)
		}
		recent = append(recent, rows)
		maxRecent = max(maxRecent, len(rows))
		delete(obj, "recentAlerts")
		if out == nil {
			out = obj
			continue
		}
		last := out["lastUpdate"]
		sumObjects.merge(out, obj)
		out["lastUpdate"] = last
	}
	out["recentAlerts"] = rowsValue(kWayMerge(recent, byNumber("timestamp", true), maxRecent))
	RespondJSON(w, http.StatusOK, out)
}

var coverageRank = map[string]int{"unavailable": 0, "available": 1, "invalid": 2, "unreadable": 3}

func authActivityMerge(w http.ResponseWriter, r *http.Request, sources []captureSource, single http.HandlerFunc) {
	q := sourceQuery(r)
	var lists [][]jsonObject
	coverage := jsonObject{}
	var limitations []any
	total := any(json.Number("0"))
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
		rows := rowsOf(obj["events"])
		for _, row := range rows {
			addCapture(row, src)
		}
		lists = append(lists, rows)
		total = addNumbers(total, obj["totalCount"])
		if c, _ := obj["coverage"].(jsonObject); c != nil {
			// The most severe state wins: a reader failure in any capture shows.
			for k, v := range c {
				if have, ok := coverage[k].(string); !ok || coverageRank[asString(v)] > coverageRank[have] {
					coverage[k] = v
				}
			}
		}
		limitations = unionValues(limitations, asList(obj["limitations"]))
	}
	out := jsonObject{"events": rowsValue(kWayMerge(lists, byNumber("timestamp", false), -1)), "totalCount": total}
	if len(coverage) > 0 {
		out["coverage"] = coverage
	}
	if len(limitations) > 0 {
		out["limitations"] = limitations
	}
	RespondJSON(w, http.StatusOK, out)
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asList(v any) []any {
	list, _ := v.([]any)
	return list
}

func itoa(n int) string { return strconv.Itoa(n) }
