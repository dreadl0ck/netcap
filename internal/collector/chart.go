// SPDX-License-Identifier: GPL-3.0-only
package collector

import (
	"log"
	"path/filepath"

	"github.com/dreadl0ck/netcap/internal/chartreport"
)

// RenderPacketsPerSecond reads the unsynchronized PPS map after capture stops.
func (c *Collector) RenderPacketsPerSecond(inputFile, out string) {
	err := chartreport.Write(filepath.Join(out, "pps-line.html"), "Throughput in packets per second",
		"File "+inputFile+" in "+c.statsInterval.String()+" intervals", "line", chartreport.Timeline("pps", c.pps))
	if err != nil {
		log.Println("cannot write throughput report:", err)
	}
}
