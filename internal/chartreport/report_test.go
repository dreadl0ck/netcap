package chartreport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPortableReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chart.html")
	series := Timeline("pps", map[time.Time]int{time.Unix(2, 0): 3, time.Unix(1, 0): 7})
	if err := Write(path, "</script><img>", "", "line", series); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	if strings.Contains(page, "</script><img>") || strings.Contains(page, "<script src=") || !strings.Contains(page, "[[1000,7],[2000,3]]") || !strings.Contains(page, "6.1.0") {
		t.Fatal("expected embedded ECharts, literal title and ordered timeline")
	}
}
