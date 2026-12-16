// SPDX-License-Identifier: GPL-3.0-only
package manager

import (
	"log"
	"path/filepath"
	"strings"

	"github.com/dreadl0ck/netcap/internal/chartreport"
)

var instance *LabelManager

func Render(out string) {
	if instance == nil {
		return
	}
	name, _, _ := strings.Cut(filepath.Base(out), ".")
	err := chartreport.Write(filepath.Join(out, name+"-scatter.html"), "Labels for "+name,
		"Displayed is the label count in "+instance.scatterDuration.String()+" intervals", "scatter",
		chartreport.Timeline("Attack", instance.scatterAttackMap), chartreport.Timeline("Normal", instance.scatterNormalMap))
	if err != nil {
		log.Println("cannot write label report:", err)
	}
}
