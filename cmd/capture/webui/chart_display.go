package webui

import "net/http"

// Display data preserves the selection rules of Explore and dashboards. The
// numeric chart_data API has a separate aggregation contract.
type displayChart struct {
	Version    int                    `json:"version"`
	Kind       string                 `json:"kind"`
	Title      string                 `json:"title"`
	Field      string                 `json:"field,omitempty"`
	ShowLegend bool                   `json:"showLegend"`
	Series     []displaySeries        `json:"series"`
	Categories []string               `json:"categories,omitempty"`
	Groups     []string               `json:"groups,omitempty"`
	Links      []displayLink          `json:"links,omitempty"`
	Layout     string                 `json:"layout,omitempty"`
	XName      string                 `json:"xName,omitempty"`
	YName      string                 `json:"yName,omitempty"`
	ZName      string                 `json:"zName,omitempty"`
	Labels     map[string]any         `json:"labels,omitempty"`
	Coverage   *RenderedChartCoverage `json:"coverage,omitempty"`
	Schematic  bool                   `json:"schematic,omitempty"`
	Notes      map[string]string      `json:"notes"`
}

type displaySeries struct {
	Name string         `json:"name"`
	Data []displayPoint `json:"data"`
}

type displayPoint struct {
	Name       string          `json:"name,omitempty"`
	Timestamp  string          `json:"timestampNs,omitempty"`
	Value      any             `json:"value,omitempty"`
	Label      any             `json:"ownedText,omitempty"`
	Category   int             `json:"category,omitempty"`
	SymbolSize float32         `json:"size,omitempty"`
	Children   []*displayPoint `json:"children,omitempty"`
}

type displayLink struct {
	Source string  `json:"source"`
	Target string  `json:"target"`
	Value  float32 `json:"value,omitempty"`
}

func writeDisplay(w http.ResponseWriter, r *http.Request, c *displayChart) {
	presentationHeaders(w, PresentationFromRequest(r))
	c.Version = 1
	c.Notes = chartCoverageTexts(c.Coverage, c.Schematic)
	if c.Coverage != nil {
		w.Header().Set("X-Netcap-Chart-Coverage", c.Coverage.Header())
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	RespondJSON(w, http.StatusOK, c)
}
