// Package chartreport writes portable, offline HTML reports.
package chartreport

import (
	_ "embed"
	"encoding/json"
	"os"
	"sort"
	"time"
)

//go:generate node ../../cmd/capture/webui/frontend/scripts/report-runtime.mjs
//go:embed runtime.js
var runtime string

type Series struct {
	Name string `json:"name"`
	Data [][2]float64 `json:"data"`
}

func Timeline[T int | float64](name string, values map[time.Time]T) Series {
	data := make([][2]float64, 0, len(values))
	for at, value := range values {
		data = append(data, [2]float64{float64(at.UnixMilli()), float64(value)})
	}
	sort.Slice(data, func(i, j int) bool { return data[i][0] < data[j][0] })
	return Series{Name: name, Data: data}
}

func Write(path, title, subtitle, kind string, series ...Series) error {
	data, err := json.Marshal(map[string]any{"title": title, "subtitle": subtitle, "kind": kind, "series": series})
	if err != nil {
		return err
	}
	page := `<!doctype html><meta charset="utf-8"><title>Netcap</title><style>body{margin:0}#chart{height:100vh}</style><div id="chart"></div><script type="application/json" id="data">` + string(data) + `</script><script>` + runtime + `</script>`
	return os.WriteFile(path, []byte(page), 0o600)
}
