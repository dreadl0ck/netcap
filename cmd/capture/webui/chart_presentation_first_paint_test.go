package webui

import (
	"bytes"
	"testing"
)

// The canvas colour must precede every blocking resource, or the chart frame
// paints white while echarts.min.js and the font stylesheet load.
func TestChartFirstPaintBackgroundPrecedesBlockingResources(t *testing.T) {
	base := `<html><head><script src="/static/echarts/echarts.min.js"></script></head><body></body></html>`
	for theme, bg := range map[string]string{"dark": chartPalettes["dark"].Background, "light": chartPalettes["light"].Background} {
		doc := finalizeChartHTML(presentChartHTML([]byte(base), chartPresentation{Presentation: Presentation{Theme: theme, Locale: "en"}}))
		early := bytes.Index(doc, []byte(`<style id="netcap-first-paint">html,body{background:`+bg+`;color-scheme:`+theme+`}`))
		if early < 0 {
			t.Fatalf("%s: first-paint style missing", theme)
		}
		for _, blocking := range []string{"<script", "<link"} {
			if i := bytes.Index(doc, []byte(blocking)); i >= 0 && i < early {
				t.Fatalf("%s: %s at %d precedes first-paint style at %d", theme, blocking, i, early)
			}
		}
	}
}
