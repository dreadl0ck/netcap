package s7comm

import (
	"fmt"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/types"
)

// Record indexes of the module (xy11) and component (xy1C) identification lists.
const (
	szlModule       = 0x1
	szlFirmware     = 0x7
	szlModuleName   = 0x2
	szlPlant        = 0x3
	szlSerial       = 0x5
	szlCPUTypeName  = 0x7
	szlComponentIdx = 0xF // the upper bits number the CPU of a redundant system
)

// identify copies what a controller says about itself into the record.
func identify(r *types.S7Comm, szl *layers.S7CommSZL) {
	for _, m := range szl.ModuleIDs {
		switch m.Index {
		case szlModule:
			r.OrderNumber = szlText(m.OrderNumber)
		case szlFirmware:
			// The version reads 'V', major, minor, patch.
			if m.Version>>8 == 'V' {
				r.FirmwareVersion = fmt.Sprintf("%d.%d.%d", m.Version&0xff, m.Release>>8, m.Release&0xff)
			}
		}
	}
	for _, c := range szl.Components {
		switch c.Index & szlComponentIdx {
		case szlModuleName:
			r.ModuleTypeName = szlText(c.Text)
		case szlPlant:
			r.PlantIdentification = szlText(c.Text)
		case szlSerial:
			r.PLCSerialNumber = szlText(c.Text)
		case szlCPUTypeName:
			r.CPUType = szlText(c.Text)
		}
	}
}

func szlText(s string) string { return strings.TrimSpace(cleanString(s)) }
