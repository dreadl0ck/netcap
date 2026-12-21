package otfields

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/types"
)

func lookup(t *testing.T, d *types.OTDetails, path string) *types.OTField {
	t.Helper()
	for _, f := range d.Fields {
		if f.Path == path {
			return f
		}
	}
	t.Fatalf("missing %s", path)
	return nil
}

func TestWireValues(t *testing.T) {
	sample := make([]byte, 64)
	binary.BigEndian.PutUint32(sample, 0xfffffffe)
	binary.BigEndian.PutUint32(sample[4:], 0x80000001)
	b := New(false)
	b.Add("SV", layers.SV{ASDUs: []layers.SVASDU{{Sample: sample, HasSmpRate: true}}})
	d := b.Details()
	if lookup(t, d, "SV.ASDUs[0].Samples92LE.Decoded[0].Value").Signed != -2 || lookup(t, d, "SV.ASDUs[0].Samples92LE.Decoded[0].Quality").Unsigned != 0x80000001 || lookup(t, d, "SV.ASDUs[0].Sample").State != "omitted" {
		t.Fatal("sample value, quality or payload policy lost")
	}
	b.Add("Variant", layers.OPCUAVariant{Value: []uint64{0, math.MaxUint64}, IsArray: true, Dimensions: []int32{2}})
	if lookup(t, d, "Variant.Value[1]").Text != "18446744073709551615" || lookup(t, d, "Variant.Value[0]").Type != "uint64" {
		t.Fatal("lost integer precision")
	}
	b.Add("PTP", layers.PTPTLV{Type: 8, Length: 8, Value: []byte{1, 2, 3, 4, 5, 6, 7, 8}})
	if !slices.ContainsFunc(d.Fields, func(f *types.OTField) bool { return strings.HasPrefix(f.Path, "PTP.Decoded") && f.State != "error" }) {
		t.Fatal("missing typed PATH_TRACE")
	}
}

func TestRetentionAndLimits(t *testing.T) {
	raw := []byte{1, 2, 3}
	b := New(true)
	b.Add("Data", raw)
	raw[0] = 4
	b.Add("FoE", layers.EtherCATFoE{Password: 123456})
	b.Add("Value", math.Inf(1))
	b.Add("Null", []int(nil))
	b.Add("Empty", []int{})
	d := b.Details()
	if !bytes.Equal(lookup(t, d, "Data").Octets, []byte{1, 2, 3}) || lookup(t, d, "FoE.Password").State != "redacted" || lookup(t, d, "Value").State != "nonfinite" || lookup(t, d, "Null").State == lookup(t, d, "Empty").State {
		t.Fatal(d)
	}
	if j, err := json.Marshal(d); err != nil || bytes.Contains(j, []byte("123456")) {
		t.Fatal("unsafe JSON", err)
	}
	for _, v := range []any{make([]byte, maxBytes+1), make([]int, maxFields+1)} {
		limit := New(true)
		limit.Add("large", v)
		r := limit.Details()
		if !r.Truncated || r.LimitPath == "" || r.Size() > maxBytes {
			t.Fatal("limit missing")
		}
	}
}

func TestRecordRoundTrips(t *testing.T) {
	for _, r := range []types.AuditRecord{&types.PTPv2{}, &types.GOOSE{}, &types.SampledValues{}, &types.EtherCAT{}, &types.AMS{}, &types.OPCUAPubSub{}, &types.IEC104{}, &types.MMS{}, &types.DNP3{}, &types.S7Comm{}, &types.Modbus{}, &types.BACnetIP{}, &types.PROFINET{}, &types.OPCUA{}, &types.IEC62351{}} {
		t.Run(reflect.TypeOf(r).Elem().Name(), func(t *testing.T) {
			d := Project("Test", []int64{-9, 0, 123})
			reflect.ValueOf(r).Elem().FieldByName("Decoded").Set(reflect.ValueOf(d))
			m := r.(proto.Message)
			wire, err := proto.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			out := reflect.New(reflect.TypeOf(r).Elem()).Interface().(proto.Message)
			if err := proto.Unmarshal(wire, out); err != nil || !proto.Equal(m, out) {
				t.Fatal("wire", err)
			}
			h, row := r.CSVHeader(), r.CSVRecord()
			i := slices.Index(h, "Decoded")
			var details types.OTDetails
			if i < 0 || len(row) != len(h) || json.Unmarshal([]byte(row[i]), &details) != nil || !proto.Equal(d, &details) {
				t.Fatalf("CSV: %v", h)
			}
			if j, err := r.JSON(); err != nil || !strings.Contains(j, "Test[0]") {
				t.Fatalf("JSON: %s %v", j, err)
			}
		})
	}
}

func BenchmarkProjection(b *testing.B) {
	v := layers.SV{ASDUs: []layers.SVASDU{{Sample: make([]byte, 64)}}}
	b.ReportAllocs()
	for b.Loop() {
		d := Project("SV", &v)
		b.ReportMetric(float64(d.Size()), "wire-B/op")
	}
}
