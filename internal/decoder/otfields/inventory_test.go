package otfields

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
)

// Review new upstream fields (particularly new secrets) before refreshing with
// OT_UPDATE_INVENTORY=1 go test -run TestInventory ./internal/decoder/otfields.
func TestInventory(t *testing.T) {
	roots := []any{layers.PTP{}, layers.PTPManagementTLV{}, layers.PTPOrganizationExtension{}, layers.GOOSE{}, layers.SV{}, layers.SVLESample{}, layers.OPCUAPubSub{}, layers.OPCUA{}, layers.OPCUAVariant{}, layers.OPCUADataValue{}, layers.ModbusPDU{}, layers.DNP3{}, layers.DNP3Fragment{}, layers.TPKT{}, layers.COTP{}, layers.ISOSession{}, layers.ISOPresentation{}, layers.ACSE{}, layers.MMS{}, layers.S7Comm{}, layers.S7CommPlusPDU{}, layers.S7CommPlusBody{}, layers.IEC104{}, layers.BVLC{}, layers.BVLC6{}, layers.BACnetSC{}, layers.BACnetMSTP{}, layers.BACnetNPDU{}, layers.BACnetAPDU{}, layers.BACnetValue{}, layers.Profinet{}, layers.ProfinetIORPC{}, layers.ProfinetDCP{}, layers.ProfinetPTCP{}, layers.ProfinetAlarm{}, layers.EtherCAT{}, layers.EtherCATTransfer{}, layers.EtherCATAMSTCP{}}
	inventory := map[string]map[string]string{}
	count := 0
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || typ == reflect.TypeFor[time.Time]() || inventory[typ.String()] != nil {
			return
		}
		fields := map[string]string{}
		inventory[typ.String()] = fields
		for i := range typ.NumField() {
			sf := typ.Field(i)
			if !sf.IsExported() {
				continue
			}
			count++
			policy := sf.Type.String()
			switch {
			case sf.Type == reflect.TypeFor[layers.BaseLayer]():
				policy += " (wire buffer excluded)"
			case sensitive(sf.Name):
				policy += " (redacted)"
			case sf.Type.Kind() == reflect.Slice && sf.Type.Elem() == reflect.TypeFor[byte]():
				policy += " (payload setting)"
			default:
				visit(sf.Type)
			}
			fields[sf.Name] = policy
		}
		// Every direct scalar must have a path even when its value is zero.
		d := New(false)
		d.Add(typ.Name(), reflect.New(typ).Interface())
		paths := map[string]bool{}
		if d.out.Truncated {
			t.Errorf("unmapped: %s", d.out.LimitPath)
		}
		for _, f := range d.out.Fields {
			paths[f.Path] = true
		}
		for i := range typ.NumField() {
			sf := typ.Field(i)
			if !sf.IsExported() || sensitive(sf.Name) {
				continue
			}
			switch sf.Type.Kind() {
			case reflect.Struct, reflect.Pointer, reflect.Array:
				continue
			}
			if !paths[typ.Name()+"."+sf.Name] {
				t.Errorf("missing %s.%s", typ, sf.Name)
			}
		}
	}
	for _, r := range roots {
		visit(reflect.TypeOf(r))
	}
	t.Logf("%d fields across %d types", count, len(inventory))
	const name = "inventory.json"
	data, err := json.MarshalIndent(inventory, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if os.Getenv("OT_UPDATE_INVENTORY") == "1" {
		if err := os.WriteFile(name, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(name)
	if err != nil || string(want) != string(data) {
		t.Fatalf("review upstream OT field changes in %s: %v", name, err)
	}
}
